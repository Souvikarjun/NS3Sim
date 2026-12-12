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

// Simulation constants and the single KEM algorithm used by this example.
constexpr uint16_t kPort = 4040;
constexpr uint32_t kTelemetryBytes = 64;
const std::string kAlgorithmName = "ML-KEM-512";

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

// The simulation uses one ML-KEM-512 group keypair. Kyber is the predecessor name;
// LibOQS exposes the standardized ML-KEM-512 algorithm.
class KyberBackend
{
  public:
    explicit KyberBackend(uint32_t vehicleCount)
    {
        m_api = OQS_KEM_new(kAlgorithmName.c_str());
        if (!m_api)
        {
            NS_FATAL_ERROR("LibOQS KEM algorithm is unavailable: "
                           << kAlgorithmName
                           << ". Build LibOQS with ML-KEM-512 enabled.");
        }

        m_publicKey.resize(m_api->length_public_key);
        m_secretKey.resize(m_api->length_secret_key);
        const auto start = std::chrono::steady_clock::now();
        if (OQS_KEM_keypair(m_api, m_publicKey.data(), m_secretKey.data()) != OQS_SUCCESS)
        {
            NS_FATAL_ERROR("LibOQS ML-KEM-512 group key generation failed");
        }
        const auto end = std::chrono::steady_clock::now();

        ++g_stats.keyGenOperations;
        g_stats.keyGenTotalNs =
            std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
        g_stats.keyStorageBytes = m_publicKey.size() + m_secretKey.size();
    }

    ~KyberBackend()
    {
        if (!m_sharedSecret.empty())
        {
            OQS_MEM_cleanse(m_sharedSecret.data(), m_sharedSecret.size());
        }
        if (!m_secretKey.empty())
        {
            OQS_MEM_cleanse(m_secretKey.data(), m_secretKey.size());
        }
        if (m_api)
        {
            OQS_KEM_free(m_api);
        }
    }

    bool Encapsulate(std::vector<uint8_t>& ciphertext)
    {
        ciphertext.resize(m_api->length_ciphertext);
        m_sharedSecret.resize(m_api->length_shared_secret);
        return OQS_KEM_encaps(m_api,
                              ciphertext.data(),
                              m_sharedSecret.data(),
                              m_publicKey.data()) == OQS_SUCCESS;
    }

    bool Decapsulate(const uint8_t* ciphertext, size_t ciphertextLength) const
    {
        if (ciphertextLength != m_api->length_ciphertext)
        {
            return false;
        }
        std::vector<uint8_t> sharedSecret(m_api->length_shared_secret);
        const OQS_STATUS status =
            OQS_KEM_decaps(m_api, sharedSecret.data(), ciphertext, m_secretKey.data());
        OQS_MEM_cleanse(sharedSecret.data(), sharedSecret.size());
        return status == OQS_SUCCESS;
    }

  private:
    OQS_KEM* m_api{nullptr};
    std::vector<uint8_t> m_publicKey;
    std::vector<uint8_t> m_secretKey;
    std::vector<uint8_t> m_sharedSecret;
};

KyberBackend* g_crypto{nullptr};

// Each vehicle periodically encapsulates a shared secret and broadcasts telemetry.
class KyberBeaconApp : public Application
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
        m_socket->SetRecvCallback(MakeCallback(&KyberBeaconApp::HandleRead, this));
        m_broadcast = InetSocketAddress(Ipv4Address("255.255.255.255"), kPort);
        const double phaseSeconds =
            m_interval.GetSeconds() * static_cast<double>(m_nodeId) / m_vehicleCount;
        Simulator::Schedule(Seconds(1.0 + phaseSeconds), &KyberBeaconApp::SendBeacon, this);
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

        std::vector<uint8_t> ciphertext;
        const auto encapsulateStart = std::chrono::steady_clock::now();
        const bool encapsulatedOk = g_crypto->Encapsulate(ciphertext);
        const auto encapsulateEnd = std::chrono::steady_clock::now();
        if (!encapsulatedOk)
        {
            NS_FATAL_ERROR("LibOQS ML-KEM-512 encapsulation failed for vehicle " << m_nodeId);
        }
        g_stats.cryptoSignTotalNs +=
            std::chrono::duration_cast<std::chrono::nanoseconds>(encapsulateEnd -
                                                                  encapsulateStart)
                .count();

        std::vector<uint8_t> payload(telemetry.begin(), telemetry.end());
        payload.insert(payload.end(), ciphertext.begin(), ciphertext.end());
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
            Simulator::Schedule(m_interval, &KyberBeaconApp::SendBeacon, this);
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
            const uint8_t* ciphertext = payload.data() + kTelemetryBytes;
            const size_t ciphertextLength = payload.size() - kTelemetryBytes;

            const auto decapsulateStart = std::chrono::steady_clock::now();
            const bool valid = g_crypto->Decapsulate(ciphertext, ciphertextLength);
            const auto decapsulateEnd = std::chrono::steady_clock::now();
            g_stats.cryptoVerifyTotalNs +=
                std::chrono::duration_cast<std::chrono::nanoseconds>(decapsulateEnd -
                                                                      decapsulateStart)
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
    std::string csvOutput = "results/v2x_kyber_results.csv";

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

    KyberBackend crypto(vehicles);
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
        Ptr<KyberBeaconApp> app = CreateObject<KyberBeaconApp>();
        app->Configure(i, vehicles, beaconInterval, duration);
        nodes.Get(i)->AddApplication(app);
        app->SetStartTime(Seconds(0.0));
        app->SetStopTime(Seconds(duration));
    }

    std::cout << "Kyber/ML-KEM-512 V2X broadcast simulation: " << vehicles
              << " vehicles, 802.11p/WAVE, " << radioRange << " m range, " << duration << " s\n"
              << "Algorithm: " << kAlgorithmName << " (KEM encapsulation/decapsulation; "
                                                     "telemetry is not encrypted)\n";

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
                 "avg_encap_ms,avg_decaps_ms,keygen_operations,keygen_total_ms,"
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
               "avg_encap_ms,avg_decaps_ms,keygen_operations,keygen_total_ms,"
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
