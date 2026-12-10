# Run the Darkbloom text demo on AMD Halo

Boot a signed inference appliance on your Halo, verify it from a mock coordinator
on a Mac using AMD Pluton TPM evidence, send an encrypted text prompt to the
Radeon GPU, and decrypt the response with a verified receipt.

**Start with the [fresh Halo runbook](RUNBOOK.md)** to build and sign the image
and set up the Mac mock coordinator. The [Wi-Fi wizard test](tools/halo-e2e/WIZARD-TEST.md)
reproduces the reference Halo's offline calibration, TPM-sealed Wi-Fi setup,
automatic first boot, and verified inference. It adds both OS choices to the
factory systemd-boot menu with AMD Linux as the default. The runbook also
provides the direct shim path and a firmware picker test.

For a visual activity indicator on the normal AMD Linux boot, see the
[Halo inference light bar](tools/halo-inference-led/README.md). You can preview
and edit the animation on a laptop before trying it on the Halo.

## Boot layout and the 110 MB EFI budget

The demo keeps a small signed boot payload on the EFI System Partition (ESP).
The large OS/runtime and model images live on the main Linux Btrfs partition.
The signed boot payload starts Darkbloom's OS directly and verifies those images
before using their contents.

```mermaid
flowchart TD
    UEFI[UEFI Secure Boot] --> SHIM[Factory shim on EFI partition]
    SHIM -->|Wizard| MENU[Factory systemd-boot]
    MENU --> UKI[MOK-signed UKI on EFI partition]
    SHIM -->|Direct shim| UKI
    UKI --> VERIFY[Initramfs reads main Btrfs partition and opens dm-verity images]
    VERIFY --> NODE[Darkbloom Node OS and GPU inference]
```

Measured EFI files from the demo's sealed boot:

| EFI component | Bytes | MB (decimal) |
| --- | ---: | ---: |
| Signed UKI, including kernel and initramfs | 23,625,712 | 23.626 |
| Factory shim | 1,036,152 | 1.036 |
| MokManager enrollment utility | 873,904 | 0.874 |
| **Total per installed demo version** | **25,535,768** | **25.536** |

With **110 MB (110,000,000 bytes)** available for Darkbloom's boot files,
this leaves approximately **84.46 MB**.
The installer also requires a **16 MiB free-space margin**; the
payload plus that margin needs approximately **42.31 MB**, within the budget.
These figures cover one demo version in addition to the existing factory boot
files. Retaining multiple versions consumes additional ESP space.

These larger files stay on the main partition under
`/var/lib/darkbloom-text-nodeos/<id>/` and do not consume the EFI budget:

| Main-partition file | Measured size |
| --- | ---: |
| `root.erofs` — OS, ROCm and inference runtime | 9.404 GB |
| `models.erofs` — model image | 18.557 GB |
| `root.verity` — OS verification tree | 74.064 MB |
| `models.verity` — model verification tree | 146.133 MB |

The UKI embeds the partition identifiers, image paths and dm-verity root hashes
in its signed command line. Its initramfs mounts the selected Btrfs filesystem
read-only, opens the verified images and starts Node OS with a RAM overlay.
The coordinator checks the resulting TPM boot measurements against the approved
release. Sharing the owner's disk partition provides storage; the owner's normal
Linux OS is offline during this boot.

The [installer](nodeos/text/install.sh) checks available ESP space before
writing. The [image build](nodeos/text/build.sh) and
[initramfs](nodeos/text/init) implement this layout.

## Requirements

- A Ryzen AI Halo with Pluton TPM, Secure Boot enabled, a monitor and keyboard
  for MOK enrollment, and an ordinary Linux account with initial sudo access.
- The Wi-Fi wizard uses the factory systemd-boot menu, a system-saved WPA2/WPA3
  Personal profile, and the Halo packages listed in runbook section 0.
- The reference software profile: RAH-002 / Ryzen AI Max+ PRO 495 / gfx1151,
  vendor Rex kernel `7.2.7+rex-amd64`, Debian systemd `257.13-1~deb13u1`,
  the vendor RyAI package feeds, and rootless Podman on the Halo.
- The image store on Btrfs top-level subvolume 5. Other disk layouts need an
  installer/initrd adaptation. Configure your own partition identifiers.
- A trusted Mac with Rust 1.96.0, Python 3, OpenSSL and Docker. Keep boot and
  release signing private keys on the Mac.
- Both machines on a reachable LAN. Allow Halo connections to Mac TCP port
  8790 while keeping the firewall enabled.
- Storage for the 18.6 GB model, its verity image, rootfs builds and installation.

This is an attested encrypted inference demo. The serving kernel and GPU stack
remain trusted; the hardware does not provide SEV-SNP or a demonstrated GPU TEE.
Use synthetic prompts. Generate your own keys and collect your own measurements.

To check the source and installation interfaces before using hardware:

```bash
bash tools/repro/check.sh
```
