"""Pinned production guest profile for the S1 disposable substrate (module:guest).

Pure stdlib constants (no third-party imports) shared by the host orchestrator
(`guest/lima_backend.py`), the in-guest acceptance tests and documentation.
Changing the image/kernel/runtime/profile requires updating these pins, the
Lima template `guest/lima/template.yaml`, the evidence record and the
attestation expectations together.
"""

from __future__ import annotations

# Pinned Ubuntu 24.04 arm64 cloud image (digest also verified against the
# Lima image cache by preflight).
IMAGE_LOCATION = (
    "https://cloud-images.ubuntu.com/releases/noble/release-20261017/"
    "ubuntu-24.04-server-cloudimg-arm64.img")
IMAGE_DIGEST = (
    "sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e")

GUEST_ARCH = "aarch64"
GUEST_VM_TYPE = "vz"
GUEST_KERNEL = "6.8.0-147-generic"
# runtime = python<version>+qemu-x86_64-<qemu-user-static version>
GUEST_RUNTIME = "python3.12.3+qemu-x86_64-8.2.2"
# Dynamic x86-64 ELFs use the cross glibc 2.39 from libc6-amd64-cross, exposed
# at the standard /lib64 + /lib/x86_64-linux-gnu loader paths in the template.
X86_64_LIBC = "libc6-amd64-cross 2.39-0ubuntu8cross1"
LIMACTL_VERSION = "2.3.0"

DEFAULT_TEMPLATE_NAME = "bdre-s1-template"
INSTANCE_PREFIX = "bdre-s1-run"
RESERVED_INSTANCE_NAMES = ("binaryrepair",)

# Guest session scratch root: root filesystem (exec mount, not /tmp, not the
# noexec /run tmpfs), 0755 owned by the guest login user; created by the
# orchestrator before copy-in. Candidate runs as uid nobody and cannot create
# entries there.
GUEST_WORK_ROOT = "/var/lib/bdre-s1"

VM_CPUS = 2
VM_MEMORY_GIB = 2
VM_DISK_GIB = 10
