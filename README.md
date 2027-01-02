# go-uefi-slim

A Go library for programs on Linux that work with the machine's UEFI
firmware (the successor of the BIOS): reading and writing EFI variables,
managing Secure Boot's keys and signature databases, signing boot loaders,
and inspecting unified kernel images. It uses the standard library and
`golang.org/x/sys` alone. What it writes is what sbctl, sbsigntools and
efitools write, so either can take over a machine the other set up.

It is for Go developers who need to set up or check Secure Boot, keep data
in the firmware, or predict a boot's measurements - without shelling out to
those tools and without a large dependency tree.

Written on its own, not derived from
[foxboron/go-uefi](https://github.com/Foxboron/go-uefi), which covers more
(boot entries, timestamps) with more dependencies; "slim" is the difference.

## How it fits

go-uefi-slim is one part of [tpm2-trust](https://github.com/tpm2-trust) and
owned by none of its projects. [aSSH](https://github.com/tpm2-trust/assh)
keeps its SSH CA in an EFI variable through it (`persist`) and checks PCR
signatures with `uki`; [kira](https://github.com/tpm2-trust/kira) and
[kira-vault](https://github.com/tpm2-trust/kira-vault) use it for their own
variables and for Secure Boot. It knows nothing of them: they pass their own
names, GUIDs and paths.

## Packages

| Package | What it does |
|---|---|
| `efivar` | EFI variables through efivarfs (`/sys/firmware/efi/efivars`): read, write, remove, list; Secure Boot's state as the firmware reports it |
| `sigdb` | Secure Boot's signature databases (PK, KEK, db, dbx): EFI_SIGNATURE_LISTs read and built |
| `authvar` | signed (authenticated) updates of those variables, as the firmware demands them outside Setup Mode |
| `authenticode` | signing and verifying boot loaders and kernel images (PE files) the way the firmware checks them |
| `mscerts` | Microsoft's KEK and db certificates, for machines that must still boot Microsoft-signed code |
| `uki` | unified kernel images (UKI: kernel, initrd and command line in one signed EFI file): sections, the value of PCR 11 they produce, systemd's `.pcrsig` signatures |

A PCR (Platform Configuration Register) is a register of the TPM, the
machine's security chip, that the boot extends with a digest of each thing
it loads; PCR 11 holds what systemd's UKI stub measured. Nothing here talks
to a TPM: the module computes the values, the caller uses them.

Status: used by the projects above. Its output is checked against sbctl's,
sbsigntools' and efitools', and it was tried on firmware (OVMF with Secure
Boot) booting Arch and Debian - see [docs/TESTING.md](docs/TESTING.md).
There are no releases or tags yet, and no backwards compatibility: one API,
the current.

## Requirements and install

- Go 1.26 or later, Linux.
- For `efivar` on a real machine: a UEFI boot with efivarfs mounted; writing
  needs root.

```
go get github.com/tpm2-trust/go-uefi-slim
```

## Quick start

Read Secure Boot's state and a variable (`efivar`):

```go
package main

import (
	"fmt"
	"log"

	"github.com/tpm2-trust/go-uefi-slim/efivar"
)

func main() {
	s := efivar.Store{} // efivarfs at /sys/firmware/efi/efivars

	st := s.SecureBootState()
	fmt.Printf("Secure Boot on: %v, Setup Mode: %v\n", st.Enabled, st.SetupMode)

	attrs, data, err := s.Read("BootCurrent", efivar.GlobalVariable)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("BootCurrent: attributes %#x, %x\n", attrs, data)
}
```

Enrol a certificate into db and sign a boot loader with it (`sigdb`,
`authvar`, `authenticode`). Keys are any `crypto.Signer` - a key file, a
YubiKey, the TPM; UEFI signatures are RSA:

```go
import (
	"crypto"
	"crypto/x509"
	"os"
	"time"

	"github.com/tpm2-trust/go-uefi-slim/authenticode"
	"github.com/tpm2-trust/go-uefi-slim/authvar"
	"github.com/tpm2-trust/go-uefi-slim/efivar"
	"github.com/tpm2-trust/go-uefi-slim/sigdb"
)

func enrolAndSign(owner efivar.GUID, dbCert, kekCert *x509.Certificate,
	dbKey, kekKey crypto.Signer, loader string) error {
	data, err := sigdb.Database{sigdb.X509(owner, dbCert)}.Bytes()
	if err != nil {
		return err
	}
	upd, err := authvar.Sign(authvar.DB, authvar.Attributes, data, kekKey, kekCert, time.Now())
	if err != nil {
		return err
	}
	if err := (efivar.Store{}).Write("db", efivar.ImageSecurityDatabase, authvar.Attributes, upd); err != nil {
		return err
	}

	img, err := os.ReadFile(loader)
	if err != nil {
		return err
	}
	signed, err := authenticode.Sign(img, dbKey, dbCert)
	if err != nil {
		return err
	}
	if err := authenticode.Verify(signed, dbCert); err != nil {
		return err
	}
	return os.WriteFile(loader+".signed", signed, 0o644)
}
```

Compute the PCR 11 a UKI will produce (`uki`):

```go
package main

import (
	"crypto"
	"fmt"
	"log"
	"os"

	"github.com/tpm2-trust/go-uefi-slim/uki"
)

func main() {
	img, err := uki.Open(os.Args[1]) // e.g. /efi/EFI/Linux/arch-linux.efi
	if err != nil {
		log.Fatal(err)
	}
	defer img.Close()

	// PCR 11 as systemd-stub and the boot phase "enter-initrd" leave it.
	v, err := img.PCR11(crypto.SHA256, []string{"enter-initrd"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("PCR 11 (sha256) in the initrd: %x\n", v)
}
```

## Security notes

- **Writing Secure Boot's variables changes what the machine boots.**
  Enrolling PK ends Setup Mode for good on that firmware; a wrong db or dbx
  can keep the machine from booting. Try it on a test VM first.
- efivarfs marks most variables immutable against an accidental `rm`; a
  write or removal here lifts the mark and always puts it back, and looking
  at a variable never creates it.
- `SecureBootState` is the firmware's word, not a measurement: a verifier
  establishes Secure Boot's state from PCR 7 and its events.

## Documentation

- [docs/PACKAGES.md](docs/PACKAGES.md) - each package in detail: what it
  writes, which formats and types, how it matches sbctl and efitools.
- [docs/TESTING.md](docs/TESTING.md) - the unit and fuzz tests, the
  privileged test, and the check on a machine's firmware (`internal/vmcheck`).
- `go doc github.com/tpm2-trust/go-uefi-slim/<package>` - the API reference.

## Contributing and testing

`go test -count=1 ./...`; the rules for changes are in
[AGENTS.md](AGENTS.md), the tests in [docs/TESTING.md](docs/TESTING.md).

## Licence

BSD 3-Clause, see [LICENSE](LICENSE).
