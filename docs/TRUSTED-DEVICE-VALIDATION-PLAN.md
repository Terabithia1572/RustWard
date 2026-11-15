# Plan: validating SanDisk and TÜBİTAK / SIR II devices

Status: **plan only. Nothing in it has been carried out.** It follows the
Kingston-only regression and comes before any class-wide default-deny
experiment.

## Why this is needed

The target policy allows two categories. For neither does 1.1.1 hold
identifiers that were recorded from a real device during this work:

- SanDisk: the catalog entry says "lab verified" (VID `0781`). The record
  was made for 1.0 and was not repeated. A stick used earlier in this
  project reported a generic controller identity (`346D:5678`) although it
  was treated as a SanDisk; it is not a trusted example.
- TÜBİTAK / SIR II: no identifiers at all.

A class-wide deny needs exact allow entries. A wrong entry either blocks the
approved device or lets an unapproved one through.

## Preconditions

1. Kingston-only regression and rollback re-verified on 1.1.1 in the VM.
2. Windows 10 VM, new named snapshot, automatic application **off**.
3. Devices: one retail SanDisk stick bought for the test, one TÜBİTAK /
   SIR II device with its owner present. No device that holds needed data.
4. Each step that changes policy is authorized separately by the owner and
   carried out by the owner in the VM.

## Part A — Record identities (read-only, no policy)

For each device, connected to the VM only:

| Step | Record |
|---|---|
| A1 | *Devices* screen: instance ID (serial part removed before filing), hardware IDs, compatible IDs, class, enumerator, driver service, parent, VID/PID, identity confidence |
| A2 | Device Manager → Details: the same properties, to confirm RustWard's reading |
| A3 | Whether the device enumerates as USBSTOR or UASP (`SCSI\`) |
| A4 | Unplug, replug in another port: which identifiers are stable |

For the TÜBİTAK / SIR II device additionally:

| Step | Record |
|---|---|
| A5 | Identities **before** unlocking: which interfaces exist (keypad or launcher volume, CD-ROM, HID) |
| A6 | Identities **after** unlocking by its owner: whether a new device appears, or the same one changes |
| A7 | Whether locked and unlocked states share a hardware ID that is specific enough for a rule |

The PIN is entered by the owner on the device or in its own software. It is
never typed into RustWard, photographed, logged or written down.

Outcome of part A: a table of identifiers per device and state, with a
judgement for each: specific to the product / shared with a controller
family / generic. Only "specific to the product" may enter the catalog.

## Part B — Decide whether a rule is possible

| Finding | Consequence |
|---|---|
| The device reports a product-specific identifier in every state | A catalog entry can be written |
| The device reports only a controller or generic identity | It cannot be allowed by brand. The only precise option is an instance-ID allow entry per physical device, which is an inventory task, not a brand rule |
| The unlock interface is a separate non-storage device | It must not be caught by a storage deny; record its class |

No catalog change is made from assumptions or from public lists alone.

## Part C — Allow-under-deny test (policy change; separate authorization)

Purpose: show that an allow entry works while a broader deny exists,
**without** the class-wide rule.

1. Guided workflow: deny by a deliberately broad identifier that matches
   both the Kingston stick and the approved device's generic compatible ID
   — only if part A shows such a shared identifier that matches no internal
   disk. Otherwise skip part C and state so.
2. Add the approved device's product-specific identifier as an allow entry.
3. Observe: without layered evaluation, **deny wins**; the approved device
   is expected to be refused. Record this as the baseline.
4. Enable layered evaluation; observe again; the approved device should be
   installed and the Kingston stick refused.
5. Verify by hand on the test sticks (create, read, delete a small file on
   the approved one; the denied one must not appear).
6. Roll back by hand; verify rollback.

## Part D — Report

A dated record with: VM and snapshot name, Windows build, device list
without serial numbers, every observed state, what was tested by hand, what
was not tested, and the rollback evidence. Results go into the catalog only
as `lab_verified` entries with a reference to that record.

## Stop conditions

- An internal disk or controller appears as affected in any checklist.
- A device behaves differently between two identical runs.
- The owner of the encrypted device is not present.
- Anything would require entering a PIN outside the device's own interface.
