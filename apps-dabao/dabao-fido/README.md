# dabao-fido

A FIDO2 (CTAP 2.0 and 2.1-pre) and U2F security key for dabao, built on `libs/opensk-core`.

Build an image with it:

```
cargo xtask dabao dabao-fido
```

## Approving requests

dabao has no screen, LED or user button. A request that needs user presence (registering, signing
in, resetting) is approved by touching **PB1, header pin 29**, with a fingertip. It is sensed
capacitively, the same way as dabao-console's `touch` command. Shorting it to GND with metal does
not register. CTAP2 requests wait up to 30 seconds; U2F hosts repeat their request until it is
approved. Only a touch that starts after the request arrives counts. The pin calibrates at
start-up, so don't touch it while the device boots.

The log goes to the hardware UART and, once the app has started, is mirrored to the USB serial
port. It shows what each request is for (for example `touch to approve: ...`). The mirror keeps no
backlog and drops text until the host has configured the USB device, so lines from start-up may
only appear on the UART.

## Credentials

Signing algorithms: ES256, EdDSA, ML-DSA-44 and ML-DSA-65.

Credentials that are not discoverable live in their encrypted credential IDs, so there is no limit
on how many there can be. Up to 50 discoverable credentials (passkeys) are stored on the device.

Everything is stored in the keystore's application slots `APP_FIDO_INDICES` (see
`libs/bao1x-api/src/offsets/dabao.rs`), 44 KiB in all. Each value is wrapped with AES-KWP under
the keystore's master key before it is written, so the slots on their own do not reveal the
credentials. A CTAP reset wipes them. The record format and how it handles power loss are
described in `src/slot_store.rs`.

The signature counter is not used, so signing in does not write to storage; relying parties see
a counter that stays 0, which WebAuthn defines as "no counter".

## Limitations

- There is no batch attestation certificate; new credentials are self-attested.
- A CANCEL from the host is not noticed while waiting for a touch; the request runs until it
  times out.
- Updates that span several keys, such as setting a PIN, are not atomic over a power loss.
