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
#include <iostream>
#include <memory>
#include <string>
#include <vector>

using namespace ns3;

namespace
{

constexpr uint16_t kPort = 4040;
constexpr uint32_t kTelemetryBytes = 64;

enum Algorithm : uint8_t
{
    ML_DSA = 0,
    FALCON = 1,
    SPHINCS = 2,
    ML_KEM = 3,
    ALGORITHM_COUNT = 4
};

const std::array<std::string, ALGORITHM_COUNT> kAlgorithmNames = {
    "ML-DSA-44", "Falcon-512", "SPHINCS+-SHA2-128f-simple", "ML-KEM-512"};

class V2xHeader : public Header
{
  public:
    V2xHeader() = default;

    V2xHeader(uint8_t algorithm, uint32_t sender, uint32_t sequence, uint64_t sendTimeNs)
        : m_algorithm(algorithm),
          m_sender(sender),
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
        return 17;
    }

    void Serialize(Buffer::Iterator iterator) const override
    {
        iterator.WriteU8(m_algorithm);
        iterator.WriteHtonU32(m_sender);
        iterator.WriteHtonU32(m_sequence);
        iterator.WriteHtonU32(static_cast<uint32_t>(m_sendTimeNs >> 32));
        iterator.WriteHtonU32(static_cast<uint32_t>(m_sendTimeNs));
    }

    uint32_t Deserialize(Buffer::Iterator iterator) override
    {
        m_algorithm = iterator.ReadU8();
        m_sender = iterator.ReadNtohU32();
        m_sequence = iterator.ReadNtohU32();
        const uint64_t high = iterator.ReadNtohU32();
        const uint64_t low = iterator.ReadNtohU32();
        m_sendTimeNs = (high << 32) | low;
        return GetSerializedSize();
    }

    void Print(std::ostream& stream) const override
    {
        stream << "algorithm=" << static_cast<uint32_t>(m_algorithm) << " sender=" << m_sender
               << " sequence=" << m_sequence;
    }

    uint8_t GetAlgorithm() const
    {
        return m_algorithm;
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
    uint8_t m_algorithm{0};
    uint32_t m_sender{0};
    uint32_t m_sequence{0};
    uint64_t m_sendTimeNs{0};
};

struct SignatureScheme
{
    OQS_SIG* api{nullptr};
    std::vector<std::vector<uint8_t>> publicKeys;
    std::vector<std::vector<uint8_t>> secretKeys;

    ~SignatureScheme()
    {
        if (api)
        {
            for (auto& key : secretKeys)
            {
                if (!key.empty())
                {
                    OQS_MEM_cleanse(key.data(), key.size());
                }
            }
            OQS_SIG_free(api);
        }
    }
};

struct KeyGenStats
{
    uint64_t operations{0};
    uint64_t totalNs{0};
    uint64_t keyStorageBytes{0};
};

std::array<KeyGenStats, ALGORITHM_COUNT> g_keyGenStats;

class OqsBackend
{
  public:
    explicit OqsBackend(uint32_t vehicleCount)
    {
        for (uint32_t i = 0; i < 3; ++i)
        {
            auto scheme = std::make_unique<SignatureScheme>();
            scheme->api = OQS_SIG_new(kAlgorithmNames[i].c_str());
            if (!scheme->api)
            {
                NS_FATAL_ERROR("LibOQS signature algorithm is unavailable: "
                               << kAlgorithmNames[i]
                               << ". Build LibOQS with this algorithm enabled.");
            }

            scheme->publicKeys.resize(vehicleCount);
            scheme->secretKeys.resize(vehicleCount);
            for (uint32_t vehicle = 0; vehicle < vehicleCount; ++vehicle)
            {
                auto& publicKey = scheme->publicKeys[vehicle];
                auto& secretKey = scheme->secretKeys[vehicle];
                publicKey.resize(scheme->api->length_public_key);
                secretKey.resize(scheme->api->length_secret_key);
                const auto keyGenStart = std::chrono::steady_clock::now();
                if (OQS_SIG_keypair(scheme->api, publicKey.data(), secretKey.data()) != OQS_SUCCESS)
                {
                    NS_FATAL_ERROR("LibOQS key generation failed for " << kAlgorithmNames[i]);
                }
                const auto keyGenEnd = std::chrono::steady_clock::now();
                ++g_keyGenStats[i].operations;
                g_keyGenStats[i].totalNs +=
                    std::chrono::duration_cast<std::chrono::nanoseconds>(keyGenEnd - keyGenStart)
                        .count();
                g_keyGenStats[i].keyStorageBytes += publicKey.size() + secretKey.size();
            }
            m_signatures[i] = std::move(scheme);
        }

        m_kem = OQS_KEM_new(kAlgorithmNames[ML_KEM].c_str());
        if (!m_kem)
        {
            NS_FATAL_ERROR("LibOQS KEM algorithm is unavailable: " << kAlgorithmNames[ML_KEM]
                                                                   << ". Build LibOQS with this algorithm enabled.");
        }
        m_kemPublicKey.resize(m_kem->length_public_key);
        m_kemSecretKey.resize(m_kem->length_secret_key);
        const auto keyGenStart = std::chrono::steady_clock::now();
        if (OQS_KEM_keypair(m_kem, m_kemPublicKey.data(), m_kemSecretKey.data()) != OQS_SUCCESS)
        {
            NS_FATAL_ERROR("LibOQS ML-KEM group key generation failed");
        }
        const auto keyGenEnd = std::chrono::steady_clock::now();
        ++g_keyGenStats[ML_KEM].operations;
        g_keyGenStats[ML_KEM].totalNs +=
            std::chrono::duration_cast<std::chrono::nanoseconds>(keyGenEnd - keyGenStart).count();
        g_keyGenStats[ML_KEM].keyStorageBytes =
            m_kemPublicKey.size() + m_kemSecretKey.size();
    }

    ~OqsBackend()
    {
        if (!m_kemSecretKey.empty())
        {
            OQS_MEM_cleanse(m_kemSecretKey.data(), m_kemSecretKey.size());
        }
        if (!m_kemSharedSecret.empty())
        {
            OQS_MEM_cleanse(m_kemSharedSecret.data(), m_kemSharedSecret.size());
        }
        if (m_kem)
        {
            OQS_KEM_free(m_kem);
        }
    }

    bool Sign(uint32_t algorithm, uint32_t sender, const uint8_t* message, size_t messageLength,
              std::vector<uint8_t>& signature)
    {
        auto& scheme = *m_signatures.at(algorithm);
        signature.resize(scheme.api->length_signature);
        size_t signatureLength = 0;
        const OQS_STATUS status =
            OQS_SIG_sign(scheme.api, signature.data(), &signatureLength, message, messageLength,
                         scheme.secretKeys.at(sender).data());
        if (status != OQS_SUCCESS)
        {
            return false;
        }
        signature.resize(signatureLength);
        return true;
    }

    bool Verify(uint32_t algorithm, uint32_t sender, const uint8_t* message, size_t messageLength,
                const uint8_t* signature, size_t signatureLength) const
    {
        const auto& scheme = *m_signatures.at(algorithm);
        return OQS_SIG_verify(scheme.api, message, messageLength, signature, signatureLength,
                              scheme.publicKeys.at(sender).data()) == OQS_SUCCESS;
    }

    bool Encapsulate(std::vector<uint8_t>& ciphertext)
    {
        ciphertext.resize(m_kem->length_ciphertext);
        m_kemSharedSecret.resize(m_kem->length_shared_secret);
        return OQS_KEM_encaps(m_kem, ciphertext.data(), m_kemSharedSecret.data(),
                              m_kemPublicKey.data()) == OQS_SUCCESS;
    }

    bool Decapsulate(const uint8_t* ciphertext, size_t ciphertextLength)
    {
        if (ciphertextLength != m_kem->length_ciphertext)
        {
            return false;
        }
        std::vector<uint8_t> sharedSecret(m_kem->length_shared_secret);
        const OQS_STATUS status =
            OQS_KEM_decaps(m_kem, sharedSecret.data(), ciphertext, m_kemSecretKey.data());
        OQS_MEM_cleanse(sharedSecret.data(), sharedSecret.size());
        return status == OQS_SUCCESS;
    }

  private:
    std::array<std::unique_ptr<SignatureScheme>, 3> m_signatures;
    OQS_KEM* m_kem{nullptr};
    std::vector<uint8_t> m_kemPublicKey;
    std::vector<uint8_t> m_kemSecretKey;
    std::vector<uint8_t> m_kemSharedSecret;
};

struct AlgorithmStats
{
    uint64_t transmitted{0};
    uint64_t sendFailures{0};
    uint64_t received{0};
    uint64_t invalid{0};
    uint64_t delayTotalNs{0};
    uint64_t delayMaxNs{0};
    uint64_t cryptoTxTotalNs{0};
    uint64_t cryptoRxTotalNs{0};
};

std::array<AlgorithmStats, ALGORITHM_COUNT> g_stats;
OqsBackend* g_crypto{nullptr};

class V2xBeaconApp : public Application
{
  public:
    void Configure(uint32_t nodeId, uint32_t vehicleCount, double intervalSeconds,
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
        m_socket->SetRecvCallback(MakeCallback(&V2xBeaconApp::HandleRead, this));
        m_broadcast = InetSocketAddress(Ipv4Address("255.255.255.255"), kPort);
        const double phaseSeconds =
            m_interval.GetSeconds() * static_cast<double>(m_nodeId) / m_vehicleCount;
        Simulator::Schedule(Seconds(1.0 + phaseSeconds), &V2xBeaconApp::SendBeacon, this);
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

        for (uint32_t algorithm = 0; algorithm < ALGORITHM_COUNT; ++algorithm)
        {
            std::vector<uint8_t> cryptoData;
            const auto cryptoStart = std::chrono::steady_clock::now();
            bool cryptoOk = false;
            if (algorithm == ML_KEM)
            {
                cryptoOk = g_crypto->Encapsulate(cryptoData);
            }
            else
            {
                cryptoOk = g_crypto->Sign(algorithm,
                                          m_nodeId,
                                          telemetry.data(),
                                          telemetry.size(),
                                          cryptoData);
            }
            const auto cryptoEnd = std::chrono::steady_clock::now();
            if (!cryptoOk)
            {
                NS_FATAL_ERROR("LibOQS operation failed for " << kAlgorithmNames[algorithm]);
            }
            g_stats[algorithm].cryptoTxTotalNs +=
                std::chrono::duration_cast<std::chrono::nanoseconds>(cryptoEnd - cryptoStart)
                    .count();

            std::vector<uint8_t> payload(telemetry.begin(), telemetry.end());
            payload.insert(payload.end(), cryptoData.begin(), cryptoData.end());
            Ptr<Packet> packet = Create<Packet>(payload.data(), payload.size());
            packet->AddHeader(V2xHeader(algorithm, m_nodeId, sequence, nowNs));
            const int sent = m_socket->SendTo(packet, 0, m_broadcast);
            if (sent < 0)
            {
                ++g_stats[algorithm].sendFailures;
            }
            else
            {
                ++g_stats[algorithm].transmitted;
            }
        }

        if (Simulator::Now() + m_interval < m_stopTime)
        {
            Simulator::Schedule(m_interval, &V2xBeaconApp::SendBeacon, this);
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
            const uint32_t algorithm = header.GetAlgorithm();
            const uint32_t sender = header.GetSender();
            if (algorithm >= ALGORITHM_COUNT || sender >= m_vehicleCount || sender == m_nodeId ||
                packet->GetSize() < kTelemetryBytes)
            {
                continue;
            }

            std::vector<uint8_t> payload(packet->GetSize());
            packet->CopyData(payload.data(), payload.size());
            const uint8_t* cryptoData = payload.data() + kTelemetryBytes;
            const size_t cryptoLength = payload.size() - kTelemetryBytes;
            const auto cryptoStart = std::chrono::steady_clock::now();
            bool valid = false;
            if (algorithm == ML_KEM)
            {
                valid = g_crypto->Decapsulate(cryptoData, cryptoLength);
            }
            else
            {
                valid = g_crypto->Verify(algorithm,
                                         sender,
                                         payload.data(),
                                         kTelemetryBytes,
                                         cryptoData,
                                         cryptoLength);
            }
            const auto cryptoEnd = std::chrono::steady_clock::now();
            g_stats[algorithm].cryptoRxTotalNs +=
                std::chrono::duration_cast<std::chrono::nanoseconds>(cryptoEnd - cryptoStart)
                    .count();
            ++g_stats[algorithm].received;
            if (!valid)
            {
                ++g_stats[algorithm].invalid;
            }

            const uint64_t nowNs = static_cast<uint64_t>(Simulator::Now().GetNanoSeconds());
            if (nowNs >= header.GetSendTimeNs())
            {
                const uint64_t delayNs = nowNs - header.GetSendTimeNs();
                g_stats[algorithm].delayTotalNs += delayNs;
                g_stats[algorithm].delayMaxNs =
                    std::max(g_stats[algorithm].delayMaxNs, delayNs);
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

int
main(int argc, char* argv[])
{
    uint32_t vehicles = 50;
    double duration = 10.0;
    double beaconInterval = 0.1;
    double radioRange = 250.0;
    double vehicleSpeed = 20.0;

    CommandLine command(__FILE__);
    command.AddValue("vehicles", "Number of vehicles (minimum 2)", vehicles);
    command.AddValue("duration", "Simulation duration in seconds (must exceed 1)", duration);
    command.AddValue("interval", "Beacon interval in seconds", beaconInterval);
    command.AddValue("range", "Maximum 802.11p radio range in metres", radioRange);
    command.AddValue("speed", "Vehicle speed in metres per second", vehicleSpeed);
    command.Parse(argc, argv);

    if (vehicles < 2 || duration <= 1.0 || beaconInterval <= 0.0 || radioRange <= 0.0 ||
        vehicleSpeed < 0.0)
    {
        NS_FATAL_ERROR("Invalid configuration: require vehicles >= 2, duration > 1, interval > 0, "
                       "range > 0, and speed >= 0");
    }

    OqsBackend crypto(vehicles);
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
    // removed = YansWifiPhyHelper::Default();
    YansWifiPhyHelper phy ;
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
        Ptr<V2xBeaconApp> app = CreateObject<V2xBeaconApp>();
        app->Configure(i, vehicles, beaconInterval, duration);
        nodes.Get(i)->AddApplication(app);
        app->SetStartTime(Seconds(0.0));
        app->SetStopTime(Seconds(duration));
    }

    std::cout << "PQC V2X broadcast simulation: " << vehicles << " vehicles, 802.11p/WAVE, "
              << radioRange << " m range, " << duration << " s\n"
              << "Schemes: ML-DSA-44, Falcon-512, SPHINCS+-SHA2-128f-simple, ML-KEM-512\n"
              << "ML-KEM uses a shared group key and measures encapsulation/decapsulation overhead; "
                 "it does not encrypt telemetry.\n";

    Simulator::Stop(Seconds(duration));
    Simulator::Run();

    std::cout << "\nAlgorithm results\n"
              << "algorithm,tx,rx,delivery_pct,invalid,avg_delay_ms,max_delay_ms,"
                 "avg_crypto_tx_ms,avg_crypto_rx_ms,keygen_operations,keygen_total_ms,"
                 "keygen_avg_ms,key_storage_bytes\n";
    for (uint32_t i = 0; i < ALGORITHM_COUNT; ++i)
    {
        const AlgorithmStats& stats = g_stats[i];
        const KeyGenStats& keyGen = g_keyGenStats[i];
        const uint64_t expected = stats.transmitted * (vehicles - 1);
        const double delivery =
            expected == 0 ? 0.0 : 100.0 * static_cast<double>(stats.received) / expected;
        const double averageDelayMs =
            stats.received == 0 ? 0.0
                                : static_cast<double>(stats.delayTotalNs) / stats.received / 1e6;
        const double averageCryptoTxMs =
            stats.transmitted == 0
                ? 0.0
                : static_cast<double>(stats.cryptoTxTotalNs) / stats.transmitted / 1e6;
        const double averageCryptoRxMs =
            stats.received == 0
                ? 0.0
                : static_cast<double>(stats.cryptoRxTotalNs) / stats.received / 1e6;
        const double totalKeyGenMs = static_cast<double>(keyGen.totalNs) / 1e6;
        const double averageKeyGenMs =
            keyGen.operations == 0 ? 0.0 : totalKeyGenMs / keyGen.operations;
        std::cout << kAlgorithmNames[i] << ',' << stats.transmitted << ',' << stats.received << ','
                  << delivery << ',' << stats.invalid << ',' << averageDelayMs << ','
                  << static_cast<double>(stats.delayMaxNs) / 1e6 << ',' << averageCryptoTxMs << ','
                  << averageCryptoRxMs << ',' << keyGen.operations << ',' << totalKeyGenMs << ','
                  << averageKeyGenMs << ',' << keyGen.keyStorageBytes << '\n';
        if (stats.sendFailures != 0)
        {
            std::cerr << "Warning: " << stats.sendFailures << " UDP send failures for "
                      << kAlgorithmNames[i] << '\n';
        }
    }

    Simulator::Destroy();
    g_crypto = nullptr;
    return 0;
}
