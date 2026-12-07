<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/canvas-night.svg"><img src="assets/readme/canvas-dawn.svg" width="100%" alt="Stambha: Apple-silicon macOS, on the PC you already have. It runs the real, unmodified Apple-silicon macOS on an ordinary Intel or AMD PC, translating it as it runs. Status: NVIDIA works; AMD and Intel experimental; Wi-Fi works on RTL8852CE; laptops partly; sound and Bluetooth coming. Speed: Stambha 0.6.1 is about 1.5x Stela 0.5.0; more speed is in progress."></picture></p>
<p align="center"><a href="https://github.com/garvitsurana271/stambha/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/btn-download-night.svg"><img src="assets/readme/btn-download-dawn.svg" width="32%" alt="Download Stambha 0.6.2"></picture></a>&nbsp;<a href="https://discord.gg/M66z9fPJy5"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/btn-discord-night.svg"><img src="assets/readme/btn-discord-dawn.svg" width="32%" alt="Join the Discord"></picture></a>&nbsp;<a href="https://garvitsurana271.github.io/stambha/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/readme/btn-website-night.svg"><img src="assets/readme/btn-website-dawn.svg" width="32%" alt="Website"></picture></a></p>
<p align="center"><sub>Stambha runs the real, unmodified Apple-silicon macOS on ordinary Intel and AMD PCs, desktops and laptops, from a USB stick. Free and open source.</sub></p>

<!-- SCREENSHOTS: add community showcase shots here once their owners say yes, each with "by @name" under it -->

## The details

| | What it means |
|---|---|
| 🖥️ **macOS on your PC** | Apple-silicon macOS boots, with NVIDIA GPU acceleration (GTX 16, RTX 20/30/40/50) |
| ⚡ **About 1.5x faster than Stela 0.5.0** | Hundreds of translator and engine improvements, and Apple's matrix engine (AMX) running natively on your CPU |
| 🛡️ **Steady** | No Wi-Fi freezes, laptop touchpads stay working, and a macOS crash stops cleanly with the log saved |
| 📶 **Wi-Fi** | Install over Wi-Fi and network inside macOS with a Realtek RTL8852CE; Intel AX211 (8086:51f1) and MediaTek MT7925 experimental |
| 🎮 **AMD & Intel graphics** | Experimental, in the same download: Radeon RX 6000 and RX 7000 cards boot macOS, and Intel Iris Xe and UHD built-in graphics reach the macOS desktop (RX 9000 in testing; early builds on Discord) |

## Safe for the system you already have

Installing macOS next to Windows or Linux should never risk them. Stambha's installer:

- uses **only unallocated space**: it never resizes, moves or deletes a partition;
- checks the partition table it's about to write against **both** GPT copies, and refuses an unexpected layout;
- **reads back every write** before making the next one;
- offers **Check only**: a full dry run of the install plan that writes nothing at all.

> [!WARNING]
> Experimental. It may not boot on your hardware, and it's slower than a real Mac. Back up anything you care about.

## Get started

1. **[Download Stambha](https://github.com/garvitsurana271/stambha/releases/latest)** for Windows or Linux. One download
   covers NVIDIA, AMD and Intel graphics; test builds are on Discord.
2. **Make the USB stick:** run `stambha create` and pick your stick. Already on Stela? `stambha update` keeps your macOS.
3. **Boot from the stick** and choose **Install macOS**. It installs into empty space next to your other systems.

Stuck? **[Join the Discord](https://discord.gg/M66z9fPJy5)**: help, hardware reports and early builds live there.

<details>
<summary><b>Requirements</b></summary>
<br>

| Part | Requirement |
|---|---|
| CPU | Intel or AMD x86-64-v2 or newer (Intel Nehalem, AMD Bulldozer). AVX2 and AVX-512 are used when present. |
| Memory | 8 GB or more with a graphics card (16 GB recommended). Built-in graphics borrow part of the RAM, so use 12 GB or more |
| Firmware | 64-bit UEFI with Secure Boot off |
| GPU | NVIDIA GeForce GTX 16 or RTX 20/30/40/50 series. Laptops with a MUX switch: use dGPU-only mode. AMD and Intel: experimental |
| Disk | NVMe, or SATA in AHCI mode, with **60 GB or more of unallocated space** (shrink a partition, leave the space empty) |
| Network | Ethernet (Intel, Realtek, Broadcom, Aquantia, Qualcomm Atheros, common USB adapters) or Realtek RTL8852CE Wi-Fi. Intel AX211 and MediaTek Wi-Fi: experimental |
| USB stick | 8 GB or more |

</details>

<details>
<summary><b>Build from source</b></summary>
<br>

```sh
git clone https://github.com/garvitsurana271/stambha
cd stambha
cargo xtask dist
```

You need [Rust](https://rustup.rs), git, Python 3.10 or newer, and LLVM 21-23 with Clang, LLD and libclang. The first
build fetches and compiles Linux, Mesa and LLVM sources and takes a long time. It writes `target/release/stela`: the
command keeps its original name until the rename to `stambha` lands.
</details>

## What's next

- **0.6.2 (out now):** AMD and Intel graphics in the main download (experimental), Intel AX211 Wi-Fi and Bluetooth,
  MediaTek Wi-Fi fixes, faster USB start, many fixes from your logs
- **In testing:** laptop battery, lid and brightness keys (`--acpi-hardware`), speed fixes measured on real hardware
- **0.6.5:** sound and Bluetooth
- **The next big release:** big speed work, macOS's own Wi-Fi menu, laptop battery, brightness and real sleep, and an
  installer app with a hardware check

## Known limitations

- **WebGL does not work in Safari, and neither does Metal in any sandboxed helper process.** The Metal
  plugin lives in `/Library/GPUBundles`, which macOS permits for most processes — Safari's own UI process
  loads it and gets a device. But `com.apple.WebKit.GPU`, the process Safari delegates WebGL to, refuses to
  map it: `Sandbox: com.apple.WebKit.GPU deny(1) file-map-executable
  /Library/GPUBundles/StelaGPU.bundle/Contents/MacOS/StelaGPU`. That profile is compiled into Apple's
  signed WebKit binary, so it cannot be read or changed from outside. `replayd` is refused the same file,
  so this is every tightly-profiled helper, not WebKit specifically. A page's canvas is created and
  immediately lost, the page itself stays responsive. Moving the plugin does not help:
  `/System/Library/Extensions` is read-only, and `/Library/Apple/System/Library/Extensions` is not an
  overlay of it. This is the same reason `system_profiler SPDisplaysDataType` lists no GPU: it enumerates
  devices, and enumeration is what needs the plugin.
- **DaVinci Resolve's timeline renders one frame and then stops**, for the same reason.

## Contributing

Pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Testing on your hardware and posting a hardware
report helps just as much. Questions: the **#faq** channel on [Discord](https://discord.gg/M66z9fPJy5). Bugs:
[open an issue](https://github.com/garvitsurana271/stambha/issues/new/choose).

<a href="https://github.com/garvitsurana271/stambha/graphs/contributors"><img src="https://contrib.rocks/image?repo=garvitsurana271/stambha" alt="Contributors"></a>

## Credits

- Stambha is built on [Stela](https://github.com/tylertms/Stela) by **Tyler Smith** (tylertms): the translator, the
  Metal driver and the Apple-silicon hardware model come from his work. Thank you, Tyler.
- The Wi-Fi driver is a Rust port of Linux's `rtw89` by Realtek and the Linux wireless developers.
- Mesa, Linux and LLVM: see [NOTICE](NOTICE).
- Everyone who contributes code, tests and reports.

Maintained by **Garvit Surana** ([@garvitsurana271](https://github.com/garvitsurana271)).

## Legal

Stambha contains no Apple software. You are responsible for following Apple's software license agreement and terms of
use. Stambha's code is GPL-2.0-or-later; files whose SPDX line says otherwise keep their own terms. The boot program
contains Linux code and is distributed as a whole under GPL-2.0-only; [NOTICE](NOTICE) gives the terms for each program.
See [LICENSE](LICENSE).

<p align="center"><sub>स्तम्भ (stambha): "pillar", as in the Ashoka pillars.</sub></p>
