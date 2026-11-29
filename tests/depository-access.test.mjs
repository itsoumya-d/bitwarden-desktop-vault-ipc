import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DepositoryAccessBroker } from "../dist/depository-access.js";

const samplePayload = "CRYSTAL_STRUCTURE_COORDINATES_3DEM_MAP_HEADER_DATA_v1.0";
const expectedHash = createHash("sha256").update(samplePayload).digest("hex");

test("test_depository_access_normal_lifecycle: registers entry, verifies retrieval and checksum match against manifest", () => {
  const broker = new DepositoryAccessBroker();
  const entry = {
    accessionId: "EMD-1234",
    title: "Cryo-EM structure of human 70S ribosome translation complex",
    depositionDate: "2026-11-29",
    resolutionAngstroms: 2.8,
    checksumSha256: expectedHash,
    fileSizeBytes: 1048576,
    status: "REL",
  };

  const reg = broker.registerEntry(entry);
  assert.equal(reg.ok, true);

  const res = broker.getEntry("EMD-1234");
  assert.equal(res.ok, true);
  assert.equal(res.data?.accessionId, "EMD-1234");
  assert.equal(res.data?.resolutionAngstroms, 2.8);
  assert.equal(res.data?.status, "REL");

  const verify = broker.verifyManifest("EMD-1234", samplePayload);
  assert.equal(verify.valid, true);
  assert.equal(verify.matchedChecksum, true);
  assert.equal(verify.calculatedSha256, expectedHash);
  assert.equal(verify.errors.length, 0);
});

test("test_empty_archive_and_missing_accession: handles empty register calls and nonexistent accession IDs with explicit error states", () => {
  const broker = new DepositoryAccessBroker();

  // Null/empty registration
  const badReg = broker.registerEntry(null);
  assert.equal(badReg.ok, false);
  assert.match(badReg.reason, /object expected/i);

  // Nonexistent accession lookup
  const missing = broker.getEntry("EMD-9999");
  assert.equal(missing.ok, false);
  assert.match(missing.reason, /not found/i);

  // Verification on missing entry
  const missingVerify = broker.verifyManifest("EMD-9999", "some data");
  assert.equal(missingVerify.valid, false);
  assert.match(missingVerify.errors[0], /not registered/i);
});

test("test_malformed_accession_format_rejection: rejects invalid accession strings not matching standard identifier regex", () => {
  const broker = new DepositoryAccessBroker();

  const malformedIds = ["invalid_id", "EMD", "PDB-1", "EMD-12345678", "../../etc/passwd", ""];
  for (const id of malformedIds) {
    const res = broker.getEntry(id);
    assert.equal(res.ok, false);
    assert.match(res.reason, /malformed accessionId/i);

    const reg = broker.registerEntry({
      accessionId: id,
      title: "Malformed Entry",
      depositionDate: "2026-11-29",
      resolutionAngstroms: 3.0,
      checksumSha256: expectedHash,
      fileSizeBytes: 100,
      status: "REL",
    });
    assert.equal(reg.ok, false);
    assert.match(reg.reason, /malformed accessionId/i);
  }
});

test("test_resolution_boundary_limits: validates numeric resolution filters at 0.1Å and 50.0Å inclusive limits", () => {
  const broker = new DepositoryAccessBroker();

  broker.registerEntry({
    accessionId: "EMD-0001",
    title: "Ultra-high resolution specimen",
    depositionDate: "2026-11-29",
    resolutionAngstroms: 0.1,
    checksumSha256: expectedHash,
    fileSizeBytes: 5000,
    status: "REL",
  });

  broker.registerEntry({
    accessionId: "EMD-0002",
    title: "Standard cryo-EM map",
    depositionDate: "2026-11-29",
    resolutionAngstroms: 3.2,
    checksumSha256: expectedHash,
    fileSizeBytes: 5000,
    status: "REL",
  });

  broker.registerEntry({
    accessionId: "EMD-0003",
    title: "Tomography sub-volume average",
    depositionDate: "2026-11-29",
    resolutionAngstroms: 50.0,
    checksumSha256: expectedHash,
    fileSizeBytes: 5000,
    status: "REL",
  });

  // Query high resolution (<= 3.2Å)
  const highRes = broker.queryEntries({ maxResolution: 3.2 });
  assert.equal(highRes.length, 2);
  assert.ok(highRes.some((e) => e.accessionId === "EMD-0001"));
  assert.ok(highRes.some((e) => e.accessionId === "EMD-0002"));

  // Query low resolution (>= 10.0Å)
  const lowRes = broker.queryEntries({ minResolution: 10.0 });
  assert.equal(lowRes.length, 1);
  assert.equal(lowRes[0].accessionId, "EMD-0003");
});

test("test_checksum_integrity_mismatch_failure: detects tampered payload content with explicit checksum diagnostic", () => {
  const broker = new DepositoryAccessBroker();
  broker.registerEntry({
    accessionId: "PDB-7ABC",
    title: "Macromolecular complex coordinates",
    depositionDate: "2026-11-29",
    resolutionAngstroms: 1.9,
    checksumSha256: expectedHash,
    fileSizeBytes: 2048,
    status: "REL",
  });

  const tamperedPayload = "CORRUPTED_OR_MODIFIED_CONTENT_DATA";
  const verify = broker.verifyManifest("PDB-7ABC", tamperedPayload);

  assert.equal(verify.valid, false);
  assert.equal(verify.matchedChecksum, false);
  assert.ok(verify.errors.length > 0);
  assert.match(verify.errors[0], /Checksum mismatch/i);
});

test("test_archive_access_audit_immutability: verifies access events are logged chronologically and store is immutable", () => {
  const broker = new DepositoryAccessBroker();
  const entry = {
    accessionId: "DEP-10020",
    title: "Deposition batch item",
    depositionDate: "2026-11-29",
    resolutionAngstroms: null,
    checksumSha256: expectedHash,
    fileSizeBytes: 1000,
    status: "HOLD",
  };

  broker.registerEntry(entry);
  broker.getEntry("DEP-10020");
  broker.verifyManifest("DEP-10020", samplePayload);

  const logs = broker.getAuditLog();
  assert.equal(logs.length, 3);
  assert.equal(logs[0].action, "REGISTER");
  assert.equal(logs[0].success, true);
  assert.equal(logs[1].action, "GET");
  assert.equal(logs[1].success, true);
  assert.equal(logs[2].action, "VERIFY");
  assert.equal(logs[2].success, true);

  // Immutability: modifying original entry object does not alter stored record
  entry.title = "MUTATED_TITLE";
  const retrieved = broker.getEntry("DEP-10020");
  assert.equal(retrieved.data?.title, "Deposition batch item");
});
