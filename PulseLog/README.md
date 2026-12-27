# PulseLog in CyberWatch

[System monitoring](https://cyberwatch-omer.impressiveoak17.chatgpt.site/#monitoring) opens a simulation on the hosted site. Use the local lab to measure your own machine. No account is required. The monitor reads only the paths supplied at startup. The browser receives counts, timestamps and utilization percentages.

## Run from the CyberWatch repository root

Use Node.js 22.13+ and a C++20 compiler. On Linux install Make and zip.

```sh
make -C PulseLog test
cd web
npm run build
node scripts/local.mjs ../PulseLog/example.txt
```

On Windows use the Visual Studio 2022 x64 Developer Command Prompt with Python 3 and Node on PATH.

```bat
cl /std:c++20 /EHsc /O2 PulseLog\count.cpp /Fe:PulseLog\count.exe
cd web
npm run build
node scripts\local.mjs ..\PulseLog\example.txt
```

Open http://127.0.0.1:3100/#monitoring. Omit the log paths for resources alone. Use up to 16 trusted regular text files of at most 8 MiB each. The C++ reader rescans each file in a separate thread about every 15 seconds. Counts cover the entire file. An unreadable input disables the batch. Check permissions and sizes before retrying.

While the panel is open the local server samples CPU busy time, RAM usage and the filesystem containing the web directory roughly every three seconds. Disk usage includes reserved blocks. Linux uses MemAvailable when present. A single reading at or above 85% CPU, 90% RAM or 90% disk triggers a visual warning. Verify workload context before escalation.

Export the last 60 samples as JSON. Open JSON reads the file in the browser and pauses sampling. Reopen the panel to resume. Imported reports are unverified and can reveal activity times. The hosted site has no connection to your local agent.

## Optional Linux CLI


How busy was the host while a set of logs was being read? Run a single sample with a compiler supporting C++20 and GNU Make on Linux.

```sh
make test
./pulselog example.txt example.txt
```

The sample contains one INFO, two WARN, one ERROR and one unclassified line. Pass up to 16 trusted regular text files. The program counts exact uppercase severity prefixes and reports by argument number in input order. It never prints log bodies. An unreadable input returns a nonzero exit status.

Each file gets a scoped jthread and a preallocated result slot. Memory scales with the longest line in each worker. The CPU interval spans processing plus 250 ms. The first eight /proc/stat counters exclude duplicate guest time. Idle includes I/O wait. MemAvailable is a host estimate, not a container limit. This is a snapshot. Avoid streams, devices and files with unbounded lines.
