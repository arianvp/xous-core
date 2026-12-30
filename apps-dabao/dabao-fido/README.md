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
credentials. A CTAP reset wipes the credentials and PIN, and keeps the attestation. The record format and how it handles power loss are
described in `src/slot_store.rs`.

The signature counter is not used, so signing in does not write to storage; relying parties see
a counter that stays 0, which WebAuthn defines as "no counter".

## Attestation

New credentials are self-attested until an attestation is provisioned. Attestation keys are
ML-DSA-44, so nothing depends on elliptic curves. Their certificates are signed by a dabao that
runs [dabao-ca](../dabao-ca), whose LMS trees are certified by an offline ML-DSA-87 root. They
are made, and provisioned, with `tools/fido-attestation-ca`:

```
fido-attestation-ca root --root root --cn "Example FIDO Root" --org "Example" --country NL
fido-attestation-ca configure-ca --org "Example" --country NL --aaguid <AAGUID> \
    --ca-issuers https://pki.example.com/fido/intermediates.p7c
fido-attestation-ca certify-ca --root root --out intermediates.p7c
fido-attestation-ca new-batch --aaguid <AAGUID> --out batch-1.der
fido-attestation-ca provision --batch batch-1.der --enterprise
```

No attestation private key passes through the host:

- **Batch attestation** signs every registration. The CA chip generates the batch key and keeps
  it. To provision it, the authenticator sends an ML-KEM-768 key, and the CA chip encrypts the
  batch seed to it. FIDO's privacy guidance is a batch of at least 100,000 devices.
- **Enterprise attestation** identifies the device. The authenticator derives the key itself and
  the CA chip certifies its public key. It is only used for the relying parties listed in
  `DABAO_FIDO_ENTERPRISE_RP_IDS` when the image is built:

  ```
  DABAO_FIDO_ENTERPRISE_RP_IDS=example.com,login.example.org cargo xtask dabao dabao-fido
  ```

  It also has to be enabled once with `fido-attestation-ca enable-enterprise` (or
  `fido2-token -S -a` once a PIN is set). Browsers only ask for it on relying parties that their
  enterprise policy lists, such as Chrome's `SecurityKeyPermitAttestation`. A relying party that
  gets none falls back to batch attestation.

Both keys come from a secret that the authenticator generates on first use and keeps in its
keystore-sealed storage, so they are bound to the chip and to the boot state the keystore derives
its key in. A CTAP reset keeps the secret. Nothing yet proves to the CA chip that the ML-KEM key
or the enterprise key comes from a dabao running dabao-fido rather than from the host: the host
is trusted at the moment it provisions a device.

Provisioning needs a touch for each attestation and sets the AAGUID from the certificates.
Neither an attestation nor, once one is programmed, the AAGUID is ever overwritten, and a CTAP
reset keeps both.

A registration carries only the attestation certificate. Relying parties get the intermediate it
names by its authority key identifier from the bundle at its AIA URL, which is where to serve
`intermediates.p7c`, and trust `root/root.der`.

A response carries the 2,420-byte signature and a certificate of about 3.3 KB, and has to fit in
the 7,609 bytes of a CTAP HID message. That leaves room for ES256, EdDSA and ML-DSA-44
credentials; ML-DSA-65 credentials fall back to self-attestation. U2F needs an ECDSA batch
attestation, which is not provisioned this way, so U2F registration fails.

`fido-attestation-ca register --rp example.com [--enterprise] --root root/root.der
--intermediates intermediates.p7c` registers a credential and verifies its attestation.

## Limitations

- A CANCEL from the host is not noticed while waiting for a touch; the request runs until it
  times out.
- Updates that span several keys, such as setting a PIN, are not atomic over a power loss.
