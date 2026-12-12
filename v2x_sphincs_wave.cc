#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/wave-module.h"

#include <oqs/oqs.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace ns3;

namespace
{

// Simulation constants and the single signature algorithm used by this example.
constexpr uint16_t kPort = 4040;
constexpr uint32_t kTelemetryBytes = 64;
const std::string kAlgorithmName = "SPHINCS+-SHA2-128f-simple";

// The packet header identifies its sender and records when the beacon was created.
class V2xHeader : public Header
{
  public:
    V2xHeader() = default;

    V2xHeader(uint32_t sender, uint32_t sequence, uint64_t sendTimeNs)
        : m_sender(sender),
          m_sequence(sequence),
          m_sendTimeNs(sendTimeNs)
    {
    }

    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("V2xHeader").SetParent<Header>().AddConstructor<V2xHeader>();
        return tid;
    }

    TypeId GetInstanceTypeId() const override
    {
        return GetTypeId();
    }

    uint32_t GetSerializedSize() const override
    {
        return 16;
    }

    void Serialize(Buffer::Iterator iterator) const override
    {
        iterator.WriteHtonU32(m_sender);
        iterator.WriteHtonU32(m_sequence);
        iterator.WriteHtonU32(static_cast<uint32_t>(m_sendTimeNs >> 32));
        iterator.WriteHtonU32(static_cast<uint32_t>(m_sendTimeNs));
    }

    uint32_t Deserialize(Buffer::Iterator iterator) override
    {
        m_sender = iterator.ReadNtohU32();
        m_sequence = iterator.ReadNtohU32();
        const uint64_t high = iterator.ReadNtohU32();
        const uint64_t low = iterator.ReadNtohU32();
        m_sendTimeNs = (high << 32) | low;
        return GetSerializedSize();
    }

    void Print(std::ostream& stream) const override
    {
        stream << "sender=" << m_sender << " sequence=" << m_sequence;
    }

    uint32_t GetSender() const
    {
        return m_sender;
    }

    uint64_t GetSendTimeNs() const
    {
        return m_sendTimeNs;
    }

  private:
    uint32_t m_sender{0};
    uint32_t m_sequence{0};
    uint64_t m_sendTimeNs{0};
};

// Collect packet, cryptographic timing, and key-generation results.
struct SimulationStats
{
    uint64_t transmitted{0};
    uint64_t sendFailures{0};
    uint64_t received{0};
    uint64_t invalid{0};
    uint64_t delayTotalNs{0};
    uint64_t delayMaxNs{0};
    uint64_t cryptoSignTotalNs{0};
    uint64_t cryptoVerifyTotalNs{0};
    uint64_t keyGenOperations{0};
    uint64_t keyGenTotalNs{0};
    uint64_t keyStorageBytes{0};
};

SimulationStats g_stats;

// Each vehicle owns an SPHINCS+-SHA2-128f-simple keypair; beacon signatures use the sender's secret key.
class SphincsBackend
{
  public:
    explicit SphincsBackend(uint32_t vehicleCount)
    {
        m_api = OQS_SIG_new(kAlgorithmName.c_str());
        if (!m_api)
        {
            NS_FATAL_ERROR("LibOQS signature algorithm is unavailable: "
                           << kAlgorithmName
                           << ". Build LibOQS with SPHINCS+-SHA2-128f-simple enabled.");
        }

        m_publicKeys.resize(vehicleCount);
        m_secretKeys.resize(vehicleCount);
        for (uint32_t vehicle = 0; vehicle < vehicleCount; ++vehicle)
        {
            auto& publicKey = m_publicKeys[vehicle];
            auto& secretKey = m_secretKeys[vehicle];
            publicKey.resize(m_api->length_public_key);
            secretKey.resize(m_api->length_secret_key);

            const auto start = std::chrono::steady_clock::now();
            if (OQS_SIG_keypair(m_api, publicKey.data(), secretKey.data()) != OQS_SUCCESS)
            {
                NS_FATAL_ERROR("LibOQS SPHINCS+-SHA2-128f-simple key generation failed for vehicle " << vehicle);
            }
            const auto end = std::chrono::steady_clock::now();

            ++g_stats.keyGenOperations;
            g_stats.keyGenTotalNs +=
                std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
            g_stats.keyStorageBytes += publicKey.size() + secretKey.size();
        }
    }

    ~SphincsBackend()
    {
        for (auto& key : m_secretKeys)
        {
            if (!key.empty())
            {
                OQS_MEM_cleanse(key.data(), key.size());
            }
        }
        if (m_api)
        {
            OQS_SIG_free(m_api);
        }
    }

    bool Sign(uint32_t sender,
              const uint8_t* message,
              size_t messageLength,
              std::vector<uint8_t>& signature)
    {
        signature.resize(m_api->length_signature);
        size_t signatureLength = 0;
        const OQS_STATUS status =
            OQS_SIG_sign(m_api,
                         signature.data(),
                         &signatureLength,
                         message,
                         messageLength,
                         m_secretKeys.at(sender).data());
        if (status != OQS_SUCCESS)
        {
            return false;
        }
        signature.resize(signatureLength);
        return true;
    }

    bool Verify(uint32_t sender,
                const uint8_t* message,
                size_t messageLength,
                const uint8_t* signature,
                size_t signatureLength) const
    {
        return OQS_SIG_verify(m_api,
                              message,
                              messageLength,
                              signature,
                              signatureLength,
                              m_publicKeys.at(sender).data()) == OQS_SUCCESS;
    }

  private:
    OQS_SIG* m_api{nullptr};
    std::vector<std::vector<uint8_t>> m_publicKeys;
    std::vector<std::vector<uint8_t>> m_secretKeys;
};

SphincsBackend* g_crypto{nullptr};

// Each vehicle periodically signs telemetry, broadcasts it, then verifies peers' beacons.
class SphincsBeaconApp : public Application
{
  public:
    void Configure(uint32_t nodeId,
                   uint32_t vehicleCount,
                   double intervalSeconds,
                   double durationSeconds)
    {
        m_nodeId = nodeId;
        m_vehicleCount = vehicleCount;
        m_interval = Seconds(intervalSeconds);
        m_stopTime = Seconds(durationSeconds);
    }

  private:
    void StartApplication() override
    {
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        if (m_socket->Bind(InetSocketAddress(Ipv4Address::GetAny(), kPort)) != 0)
        {
            NS_FATAL_ERROR("Failed to bind V2X UDP socket on vehicle " << m_nodeId);
        }
        m_socket->SetAllowBroadcast(true);
        m_socket->SetRecvCallback(MakeCallback(&SphincsBeaconApp::HandleRead, this));
        m_broadcast = InetSocketAddress(Ipv4Address("255.255.255.255"), kPort);
        const double phaseSeconds =
            m_interval.GetSeconds() * static_cast<double>(m_nodeId) / m_vehicleCount;
        Simulator::Schedule(Seconds(1.0 + phaseSeconds), &SphincsBeaconApp::SendBeacon, this);
    }

    void StopApplication() override
    {
        if (m_socket)
        {
            m_socket->Close();
            m_socket = nullptr;
        }
    }

    void SendBeacon()
    {
        if (Simulator::Now() >= m_stopTime)
        {
            return;
        }

        std::array<uint8_t, kTelemetryBytes> telemetry{};
        const uint64_t nowNs = static_cast<uint64_t>(Simulator::Now().GetNanoSeconds());
        const uint32_t sequence = m_sequence++;
        const int written = std::snprintf(reinterpret_cast<char*>(telemetry.data()),
                                          telemetry.size(),
                                          "V2X|vehicle=%u|sequence=%u|time_ns=%llu",
                                          m_nodeId,
                                          sequence,
                                          static_cast<unsigned long long>(nowNs));
        if (written < 0 || static_cast<size_t>(written) >= telemetry.size())
        {
            NS_FATAL_ERROR("Failed to format V2X telemetry");
        }

        std::vector<uint8_t> signature;
        const auto signStart = std::chrono::steady_clock::now();
        const bool signedOk =
            g_crypto->Sign(m_nodeId, telemetry.data(), telemetry.size(), signature);
        const auto signEnd = std::chrono::steady_clock::now();
        if (!signedOk)
        {
            NS_FATAL_ERROR("LibOQS SPHINCS+-SHA2-128f-simple signing failed for vehicle " << m_nodeId);
        }
        g_stats.cryptoSignTotalNs +=
            std::chrono::duration_cast<std::chrono::nanoseconds>(signEnd - signStart).count();

        std::vector<uint8_t> payload(telemetry.begin(), telemetry.end());
        payload.insert(payload.end(), signature.begin(), signature.end());
        Ptr<Packet> packet = Create<Packet>(payload.data(), payload.size());
        packet->AddHeader(V2xHeader(m_nodeId, sequence, nowNs));
        const int sent = m_socket->SendTo(packet, 0, m_broadcast);
        if (sent < 0)
        {
            ++g_stats.sendFailures;
        }
        else
        {
            ++g_stats.transmitted;
        }

        if (Simulator::Now() + m_interval < m_stopTime)
        {
            Simulator::Schedule(m_interval, &SphincsBeaconApp::SendBeacon, this);
        }
    }

    void HandleRead(Ptr<Socket> socket)
    {
        Address from;
        Ptr<Packet> packet;
        while ((packet = socket->RecvFrom(from)))
        {
            V2xHeader header;
            if (packet->GetSize() < header.GetSerializedSize())
            {
                continue;
            }
            packet->RemoveHeader(header);

            const uint32_t sender = header.GetSender();
            if (sender >= m_vehicleCount || sender == m_nodeId ||
                packet->GetSize() < kTelemetryBytes)
            {
                continue;
            }

            std::vector<uint8_t> payload(packet->GetSize());
            packet->CopyData(payload.data(), payload.size());
            const uint8_t* signature = payload.data() + kTelemetryBytes;
            const size_t signatureLength = payload.size() - kTelemetryBytes;

            const auto verifyStart = std::chrono::steady_clock::now();
            const bool valid = g_crypto->Verify(sender,
                                                payload.data(),
                                                kTelemetryBytes,
                                                signature,
                                                signatureLength);
            const auto verifyEnd = std::chrono::steady_clock::now();
            g_stats.cryptoVerifyTotalNs +=
                std::chrono::duration_cast<std::chrono::nanoseconds>(verifyEnd - verifyStart)
                    .count();

            ++g_stats.received;
            if (!valid)
            {
                ++g_stats.invalid;
            }

            const uint64_t nowNs = static_cast<uint64_t>(Simulator::Now().GetNanoSeconds());
            if (nowNs >= header.GetSendTimeNs())
            {
                const uint64_t delayNs = nowNs - header.GetSendTimeNs();
                g_stats.delayTotalNs += delayNs;
                g_stats.delayMaxNs = std::max(g_stats.delayMaxNs, delayNs);
            }
        }
    }

    uint32_t m_nodeId{0};
    uint32_t m_vehicleCount{0};
    uint32_t m_sequence{0};
    Time m_interval;
    Time m_stopTime;
    Ptr<Socket> m_socket;
    Address m_broadcast;
};

} // namespace

// Parse options, install the WAVE network and mobility models, and run the simulation.
int
main(int argc, char* argv[])
{
    uint32_t vehicles = 50;
    double duration = 10.0;
    double beaconInterval = 0.1;
    double radioRange = 250.0;
    double vehicleSpeed = 20.0;
    std::string csvOutput = "results/v2x_sphincs_results.csv";

    CommandLine command(__FILE__);
    command.AddValue("vehicles", "Number of vehicles (minimum 2)", vehicles);
    command.AddValue("duration", "Simulation duration in seconds (must exceed 1)", duration);
    command.AddValue("interval", "Beacon interval in seconds", beaconInterval);
    command.AddValue("range", "Maximum 802.11p radio range in metres", radioRange);
    command.AddValue("speed", "Vehicle speed in metres per second", vehicleSpeed);
    command.AddValue("csv", "CSV file for simulation results", csvOutput);
    command.Parse(argc, argv);

    if (vehicles < 2 || duration <= 1.0 || beaconInterval <= 0.0 || radioRange <= 0.0 ||
        vehicleSpeed < 0.0)
    {
        NS_FATAL_ERROR("Invalid configuration: require vehicles >= 2, duration > 1, interval > 0, "
                       "range > 0, and speed >= 0");
    }

    SphincsBackend crypto(vehicles);
    g_crypto = &crypto;

    NodeContainer nodes;
    nodes.Create(vehicles);

    MobilityHelper mobility;
    mobility.SetMobilityModel("ns3::ConstantVelocityMobilityModel");
    mobility.Install(nodes);
    for (uint32_t i = 0; i < vehicles; ++i)
    {
        Ptr<ConstantVelocityMobilityModel> model =
            nodes.Get(i)->GetObject<ConstantVelocityMobilityModel>();
        model->SetPosition(Vector(25.0 * i, 4.0 * (i % 2), 0.0));
        model->SetVelocity(Vector(vehicleSpeed, 0.0, 0.0));
    }

    YansWifiChannelHelper channel = YansWifiChannelHelper::Default();
    channel.AddPropagationLoss("ns3::RangePropagationLossModel",
                               "MaxRange",
                               DoubleValue(radioRange));
    YansWifiPhyHelper phy = YansWifiPhyHelper::Default();
    phy.SetChannel(channel.Create());

    Wifi80211pHelper wifi = Wifi80211pHelper::Default();
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                 "DataMode",
                                 StringValue("OfdmRate6MbpsBW10MHz"),
                                 "ControlMode",
                                 StringValue("OfdmRate6MbpsBW10MHz"));
    NqosWaveMacHelper mac = NqosWaveMacHelper::Default();
    NetDeviceContainer devices = wifi.Install(phy, mac, nodes);

    InternetStackHelper internet;
    internet.Install(nodes);
    Ipv4AddressHelper addresses;
    addresses.SetBase("10.1.0.0", "255.255.0.0");
    addresses.Assign(devices);

    for (uint32_t i = 0; i < vehicles; ++i)
    {
        Ptr<SphincsBeaconApp> app = CreateObject<SphincsBeaconApp>();
        app->Configure(i, vehicles, beaconInterval, duration);
        nodes.Get(i)->AddApplication(app);
        app->SetStartTime(Seconds(0.0));
        app->SetStopTime(Seconds(duration));
    }

    std::cout << "SPHINCS+ V2X broadcast simulation: " << vehicles
              << " vehicles, 802.11p/WAVE, " << radioRange << " m range, " << duration << " s\n"
              << "Algorithm: " << kAlgorithmName << " (signatures authenticate telemetry; "
                                                     "they do not encrypt it)\n";

    Simulator::Stop(Seconds(duration));
    Simulator::Run();

    // Print packet delivery, delay, cryptographic timing, and key-storage results.
    const uint64_t expected = g_stats.transmitted * (vehicles - 1);
    const double delivery =
        expected == 0 ? 0.0 : 100.0 * static_cast<double>(g_stats.received) / expected;
    const double averageDelayMs =
        g_stats.received == 0
            ? 0.0
            : static_cast<double>(g_stats.delayTotalNs) / g_stats.received / 1e6;
    const double averageSignMs =
        g_stats.transmitted == 0
            ? 0.0
            : static_cast<double>(g_stats.cryptoSignTotalNs) / g_stats.transmitted / 1e6;
    const double averageVerifyMs =
        g_stats.received == 0
            ? 0.0
            : static_cast<double>(g_stats.cryptoVerifyTotalNs) / g_stats.received / 1e6;
    const double totalKeyGenMs = static_cast<double>(g_stats.keyGenTotalNs) / 1e6;
    const double averageKeyGenMs =
        g_stats.keyGenOperations == 0 ? 0.0 : totalKeyGenMs / g_stats.keyGenOperations;

    std::cout << "\nAlgorithm results\n"
              << "algorithm,tx,rx,delivery_pct,invalid,avg_delay_ms,max_delay_ms,"
                 "avg_sign_ms,avg_verify_ms,keygen_operations,keygen_total_ms,"
                 "keygen_avg_ms,key_storage_bytes\n"
              << kAlgorithmName << ',' << g_stats.transmitted << ',' << g_stats.received << ','
              << delivery << ',' << g_stats.invalid << ',' << averageDelayMs << ','
              << static_cast<double>(g_stats.delayMaxNs) / 1e6 << ',' << averageSignMs << ','
              << averageVerifyMs << ',' << g_stats.keyGenOperations << ',' << totalKeyGenMs << ','
              << averageKeyGenMs << ',' << g_stats.keyStorageBytes << '\n';

    const std::filesystem::path csvPath(csvOutput);
    if (csvPath.has_parent_path())
    {
        std::error_code directoryError;
        std::filesystem::create_directories(csvPath.parent_path(), directoryError);
        if (directoryError)
        {
            NS_FATAL_ERROR("Failed to create CSV directory "
                           << csvPath.parent_path().string() << ": " << directoryError.message());
        }
    }

    std::ofstream csvFile(csvPath);
    if (!csvFile)
    {
        NS_FATAL_ERROR("Failed to open CSV results file: " << csvOutput);
    }
    csvFile << "algorithm,tx,rx,delivery_pct,invalid,avg_delay_ms,max_delay_ms,"
               "avg_sign_ms,avg_verify_ms,keygen_operations,keygen_total_ms,"
               "keygen_avg_ms,key_storage_bytes\n"
             << kAlgorithmName << ',' << g_stats.transmitted << ',' << g_stats.received << ','
             << delivery << ',' << g_stats.invalid << ',' << averageDelayMs << ','
             << static_cast<double>(g_stats.delayMaxNs) / 1e6 << ',' << averageSignMs << ','
             << averageVerifyMs << ',' << g_stats.keyGenOperations << ',' << totalKeyGenMs << ','
             << averageKeyGenMs << ',' << g_stats.keyStorageBytes << '\n';
    csvFile.close();
    if (!csvFile)
    {
        NS_FATAL_ERROR("Failed to write CSV results file: " << csvOutput);
    }
    std::cout << "CSV results written to " << csvOutput << '\n';

    if (g_stats.sendFailures != 0)
    {
        std::cerr << "Warning: " << g_stats.sendFailures << " UDP send failures\n";
    }

    Simulator::Destroy();
    g_crypto = nullptr;
    return 0;
}
