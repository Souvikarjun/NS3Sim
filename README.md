# V2X PQC broadcast simulation

This example simulates periodic vehicle beacons over ns-3's 802.11p/WAVE radio and uses
LibOQS for post-quantum cryptographic operations. It compares ML-DSA, Falcon, SPHINCS+, and
ML-KEM while measuring radio delivery and packet delay.

## Requirements

- An ns-3 release built with the WAVE/802.11p, Wi-Fi, mobility, internet, and network modules.
- LibOQS headers and library available to the compiler and linker.
- The LibOQS build must provide these algorithm names:
  - `ML-DSA-44`
  - `Falcon-512`
  - `SPHINCS+-SHA2-128f-simple`
  - `ML-KEM-512`

Algorithm availability depends on the LibOQS version and build configuration. The program stops
with an error if one of the requested algorithms is unavailable.

## Build

For an ns-3 source-tree build, copy `v2x_pqc_wave.cc` into that tree's `scratch/` directory, then
configure the scratch executable to include the LibOQS headers and link against the LibOQS
library (usually named `oqs`). Build it using the ns-3 build system, for example:

```sh
./ns3 configure --enable-examples
./ns3 build scratch_v2x_pqc_wave
```

The exact scratch target name can vary by ns-3 release. Make sure the target links LibOQS; ns-3
does not add that dependency automatically.

If ns-3 and LibOQS are installed with `pkg-config` metadata, a direct build may work with:

```sh
c++ -std=c++17 v2x_pqc_wave.cc -o v2x_pqc_wave \ $(pkg-config --cflags --libs ns3-core ns3-network ns3-mobility ns3-internet ns3-wifi ns3-wave liboqs)
```

Package names and linker flags vary between ns-3 installations. Adjust the module names or use
your installation's CMake/build configuration if `pkg-config` cannot find them.

## Run

From the ns-3 source tree, run the scratch program through the ns-3 launcher:

```sh
./ns3 run "scratch_v2x_pqc_wave --vehicles=12 --duration=10 --interval=0.1 --range=250 --speed=20"
```

For a directly built executable:

```sh
./v2x_pqc_wave --vehicles=12 --duration=10 --interval=0.1 --range=250 --speed=20
```

All options are optional. Defaults and constraints:

| Option | Default | Meaning |
| --- | ---: | --- |
| `--vehicles` | `50` | Number of vehicles; must be at least 2 |
| `--duration` | `10` | Simulation duration in seconds; must exceed 1 |
| `--interval` | `0.1` | Time between beacon batches in seconds; must be positive |
| `--range` | `250` | Maximum radio range in metres; must be positive |
| `--speed` | `20` | Vehicle speed in metres per second; must be nonnegative |

Vehicles begin 25 metres apart in two lanes and travel in the same direction at the configured
speed. Each beacon interval, each vehicle broadcasts one packet for each algorithm. The packets
share the 802.11p channel, so channel access contention and packet loss are represented by the
ns-3 radio model. Each vehicle's first beacon is phased across one beacon interval to avoid every
node transmitting on the same simulation tick. This reduces synchronized collisions but does not
remove channel saturation; reduce the vehicle count or beacon rate if delivery remains low. The
range setting is applied through a propagation-loss model.

## Results

The program prints one CSV-style row per algorithm with:

- `tx` and `rx`: transmitted packets and packets received by other vehicles.
- `delivery_pct`: received packets divided by `tx * (vehicles - 1)`. This denominator includes
  vehicles outside radio range.
- `invalid`: signature verification failures for signature algorithms; for ML-KEM, decapsulation
  API failures only.
- `avg_delay_ms` and `max_delay_ms`: simulated time from send to receive callback.
- `avg_crypto_tx_ms` and `avg_crypto_rx_ms`: measured average wall-clock LibOQS operation times.
- `keygen_operations`, `keygen_total_ms`, and `keygen_avg_ms`: number of keypairs generated,
  total wall-clock key-generation time, and average time per keypair. Signature keypairs are
  generated once per vehicle; the ML-KEM group keypair is generated once.
- `key_storage_bytes`: combined size of the persistent public- and secret-key buffers held by the
  simulation. It does not include LibOQS internal allocations, temporary packet buffers, or process
  overhead.

Cryptographic wall-clock timings are reported separately and are not added to simulated network
delay. The `avg_crypto_tx_ms` value is signing time for the signature algorithms and encapsulation
time for ML-KEM; `avg_crypto_rx_ms` is verification time or decapsulation time respectively. These
are not encryption/decryption timings: signatures provide authenticity, while the current ML-KEM
path establishes a shared secret but does not encrypt the telemetry.

To measure total process peak memory on Linux or WSL, first build the program, locate the generated
native executable, then run that executable directly under GNU `time`:

```sh
find build -type f -executable -name '*v2x_pqc_wave*'
/usr/bin/time -v /path/to/generated-v2x_pqc-wave --vehicles=12 --duration=10
```

Read `Maximum resident set size` in `time`'s output (GNU `time` reports this in KiB). Use
`key_storage_bytes` when comparing the key-buffer footprint; peak RSS also includes ns-3, LibOQS,
the simulator, and other runtime allocations. On Windows, use Task Manager or Process Explorer to
observe the executable's peak working set; the built-in key-buffer figure is platform-independent.

## Modeling notes

- ML-DSA-44, Falcon-512, and SPHINCS+-SHA2-128f-simple sign the beacon telemetry. Receivers verify
  signatures using the sender's generated public key.
- ML-KEM-512 performs encapsulation and decapsulation using one shared group key. Its packet
  contains the telemetry and KEM ciphertext; the telemetry is **not encrypted**. ML-KEM is a key
  encapsulation mechanism, not a signature or standalone encryption algorithm. A real broadcast
  system needs a separate group-key distribution and authenticated-encryption design.
- The vehicle layout and propagation model are intentionally simple and are suitable for
  comparative simulation, not as a calibrated road/channel model.

## ML-DSA-only variant

`v2x_mldsa_wave.cc` is a separate version that sends one ML-DSA-44-signed beacon per interval.
It does not initialize or require Falcon, SPHINCS+/SLH-DSA, or ML-KEM. Copy it into ns-3's
`scratch/` directory. Add this executable entry to `scratch/CMakeLists.txt`, using the LibOQS
include and library variables already configured for your build:

```cmake
build_exec(
  EXECNAME scratch_v2x_mldsa_wave
  SOURCE_FILES v2x_mldsa_wave.cc
  LIBRARIES_TO_LINK
    ${libcore}
    ${libinternet}
    ${libmobility}
    ${libnetwork}
    ${libwave}
    ${libwifi}
    ${OQS_LIBRARY}
)

target_include_directories(scratch_v2x_mldsa_wave PRIVATE "${OQS_INCLUDE_DIR}")
```

Build and run it from the ns-3 source directory:

```sh
./ns3 build scratch_v2x_mldsa_wave
./ns3 run "scratch_v2x_mldsa_wave --vehicles=12 --duration=10"
```

The command-line options and defaults are the same as the multi-algorithm simulation. Results
contain a single ML-DSA-44 row with packet delivery, signature verification, timing, and key
storage statistics. By default, the row is written to `results/v2x_mldsa_results.csv`; the
`results/` directory is created automatically when needed. Use `--csv=<path>` to choose another
output file.

For example:

```sh
./ns3 run "scratch_v2x_mldsa_wave --vehicles=12 --duration=10 --csv=results/run_12v.csv"
```

The CSV file contains a header and one result row:

```csv
algorithm,tx,rx,delivery_pct,invalid,avg_delay_ms,max_delay_ms,avg_sign_ms,avg_verify_ms,keygen_operations,keygen_total_ms,keygen_avg_ms,key_storage_bytes
ML-DSA-44,108,576,48.48,0,1.25,4.80,0.43,0.52,12,5.16,0.43,46464
```

The example values are illustrative; each run produces measurements for the selected vehicle
count, duration, beacon interval, radio range, and speed.

- `tx`: successfully sent UDP beacons.
- `rx`: received beacons after removing packets sent by the receiving vehicle itself.
- `delivery_pct`: `rx / (tx * (vehicles - 1)) * 100`.
- `invalid`: signatures that failed ML-DSA verification.
- `avg_delay_ms` and `max_delay_ms`: average and maximum simulated network delay.
- `avg_sign_ms` and `avg_verify_ms`: average wall-clock time for LibOQS signing and verification.
- `keygen_operations`, `keygen_total_ms`, and `keygen_avg_ms`: vehicle keypair generation count,
  total time, and average time.
- `key_storage_bytes`: combined public-key and secret-key buffer storage held by the simulation.

The console also prints the CSV header and row. Cryptographic timing is measured as wall-clock
time and is not included in simulated network delay. A new run overwrites the selected CSV file,
so use a distinct `--csv=<path>` for each configuration or experimental repetition that you want
to preserve.

## Falcon-only variant

`v2x_falcon_wave.cc` is a separate version that sends one Falcon-512-signed beacon per interval.
It initializes only the Falcon-512 signature scheme and does not require ML-DSA, SPHINCS+/SLH-DSA,
or ML-KEM. Copy it into ns-3's `scratch/` directory and add this executable entry to
`scratch/CMakeLists.txt`:

```cmake
build_exec(
  EXECNAME scratch_v2x_falcon_wave
  SOURCE_FILES v2x_falcon_wave.cc
  LIBRARIES_TO_LINK
    ${libcore}
    ${libinternet}
    ${libmobility}
    ${libnetwork}
    ${libwave}
    ${libwifi}
    ${OQS_LIBRARY}
)

target_include_directories(scratch_v2x_falcon_wave PRIVATE "${OQS_INCLUDE_DIR}")
```

Build and run it from the ns-3 source directory:

```sh
./ns3 build scratch_v2x_falcon_wave
./ns3 run "scratch_v2x_falcon_wave --vehicles=12 --duration=10"
```

The ML-DSA and Falcon variants accept the same vehicle, duration, interval, radio-range, speed,
and `--csv=<path>` options. The Falcon variant writes its single result row by default to
`results/v2x_falcon_results.csv`. Use `--csv=results/run_12v_falcon.csv` to select another file.

Its output columns are:

```csv
algorithm,tx,rx,delivery_pct,invalid,avg_delay_ms,max_delay_ms,avg_sign_ms,avg_verify_ms,keygen_operations,keygen_total_ms,keygen_avg_ms,key_storage_bytes
Falcon-512,108,576,48.48,0,1.25,4.80,0.43,0.52,12,5.16,0.43,26136
```

Here, `invalid` counts failed Falcon-512 signature verifications, `avg_sign_ms` and
`avg_verify_ms` contain wall-clock LibOQS operation timings, and `key_storage_bytes` contains the
combined Falcon public-key and secret-key storage. The result file is overwritten by a subsequent
run that uses the same path.

## Plotting algorithm timings and key storage

The `plots/` folder contains a self-contained Python script for each algorithm and two
self-contained combined plot scripts. Each can be edited independently; the per-algorithm scripts
do not import code from the combined plotters or from one another. They read the result CSV and
create SVG charts using only Python's standard library. The per-algorithm scripts write their own
SVGs, while the combined scripts write `all_algorithms.svg` and `compare_algorithms.svg`.
Charts compare crypto operation times, average key-generation time, and persistent key-storage
bytes. Network delay and delivery fields are intentionally not plotted. Zero
verify/decapsulation timings are treated as unavailable rather than as zero-cost operations.

Run a specific algorithm plot or the combined plots from the repository directory:

```sh
python plots/plot_mldsa.py Result.csv --output-dir charts
python plots/plot_falcon.py Result.csv --output-dir charts
python plots/plot_sphincs.py Result.csv --output-dir charts
python plots/plot_kyber.py Result.csv --output-dir charts
python plots/plot_all_algorithms.py Result.csv --output-dir charts
python plots/compare_algorithms.py Result.csv --output-dir charts
```

The default input is `FixedResults.csv` and the default output directory is `charts/`. The
SPHINCS plot also accepts SLH-DSA algorithm labels, and the Kyber plot accepts ML-KEM labels.
Positive timing samples and key-storage values are averaged across matching CSV rows. The timing
charts use vertical bars and a logarithmic time axis so fast lattice operations and slower
hash-based signing can be viewed together. The comparison chart includes derived execution time,
individual crypto-operation times, average key-generation time, and has a separate memory panel
since milliseconds and bytes have different units.

The CSV has no total execution-time column, so the charts derive average execution time as
`avg_encap_ms + avg_decaps_ms`. For signature algorithms, these fields represent signing and
verification; for ML-KEM, they represent encapsulation and decapsulation. If either measurement
is unavailable, the chart marks the partial sum with an asterisk. The memory column measures
`key_storage_bytes` (persistent key buffers), not the process's total RAM usage.

## SPHINCS+-only variant

`v2x_sphincs_wave.cc` is a separate SPHINCS+-SHA2-128f-simple signature variant. Copy it into
ns-3's `scratch/` directory and add this executable entry to `scratch/CMakeLists.txt`:

```cmake
build_exec(
  EXECNAME scratch_v2x_sphincs_wave
  SOURCE_FILES v2x_sphincs_wave.cc
  LIBRARIES_TO_LINK
    ${libcore}
    ${libinternet}
    ${libmobility}
    ${libnetwork}
    ${libwave}
    ${libwifi}
    ${OQS_LIBRARY}
)

target_include_directories(scratch_v2x_sphincs_wave PRIVATE "${OQS_INCLUDE_DIR}")
```

Build and run:

```sh
./ns3 build scratch_v2x_sphincs_wave
./ns3 run "scratch_v2x_sphincs_wave --vehicles=12 --duration=10"
```

The standalone variant accepts the same options as the ML-DSA and Falcon variants. It writes one
SPHINCS+ result row by default to `results/v2x_sphincs_results.csv` and supports
`--csv=<path>`.

## Kyber/ML-KEM-only variant

`v2x_kyber_wave.cc` is a separate ML-KEM-512 KEM variant. `ML-KEM-512` is the standardized name
for the NIST implementation derived from the Kyber family; LibOQS exposes it under this name.
The variant uses one group public/private keypair, measures encapsulation and decapsulation, and
does not encrypt the telemetry.

Copy it into ns-3's `scratch/` directory and add:

```cmake
build_exec(
  EXECNAME scratch_v2x_kyber_wave
  SOURCE_FILES v2x_kyber_wave.cc
  LIBRARIES_TO_LINK
    ${libcore}
    ${libinternet}
    ${libmobility}
    ${libnetwork}
    ${libwave}
    ${libwifi}
    ${OQS_LIBRARY}
)

target_include_directories(scratch_v2x_kyber_wave PRIVATE "${OQS_INCLUDE_DIR}")
```

Build and run:

```sh
./ns3 build scratch_v2x_kyber_wave
./ns3 run "scratch_v2x_kyber_wave --vehicles=12 --duration=10"
```

The Kyber variant accepts the same command-line options and writes by default to
`results/v2x_kyber_results.csv`. Its CSV columns use `avg_encap_ms` and `avg_decaps_ms` instead
of signing and verification columns. `invalid` counts ML-KEM decapsulation API failures.
