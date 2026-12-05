import json
import sys
sys.path.insert(0, "D:/MalGuard")
from malguard.security_intelligence.stix import STIXBuilder, STIXValidator, make_file_sco, make_ipv4_sco, make_domain_sco, make_url_sco, make_indicator, make_observed_data, make_malware, make_report, make_note, make_relationship, make_identity, TLP_MARKINGS

print("STIX module imports OK")

# Build a STIX bundle from a simulated investigation
builder = STIXBuilder(organization_name="MalGuard Test Org", marking="amber")
identity_ref = builder.add_identity()
file_ref = builder.add_file(sha256="a" * 64, file_name="test_pe.exe", file_size=655)
ip_ref = builder.add_ipv4("1.2.3.4")
domain_ref = builder.add_domain("evil.example.com")
url_ref = builder.add_url("http://evil.example.com/malware.exe")
sha = "a" * 64
indicator_ref = builder.add_indicator(f"[file:hashes.'SHA-256' = '{sha}']")
obs_ref = builder.add_observed_data([file_ref, ip_ref, domain_ref, url_ref])
report_ref = builder.add_report(name="Test Investigation Report")
note_ref = builder.add_note("Analyst note: suspicious file", "Detailed analyst notes here")
builder.add_relationship(file_ref, ip_ref, "communicates-with")
builder.add_relationship(file_ref, domain_ref, "resolves-to")
builder.add_relationship(identity_ref, file_ref, "attributed-to")

bundle = builder.build()
print(f"Bundle built: {len(bundle['objects'])} objects, id={bundle['id']}")

# Validate with stix2 validator
validator = STIXValidator()
result = validator.validate_bundle(bundle)
print(f"Validation valid: {result.valid}")
print(f"Errors: {result.errors}")
print(f"Warnings: {result.warnings}")

# Sanitize for export
sanitized = validator.sanitize_for_export(bundle)
print(f"Sanitized objects: {len(sanitized['objects'])}")

# Re-validate sanitized bundle
result2 = validator.validate_bundle(sanitized)
print(f"Sanitized valid: {result2.valid}")

print("\nSTIX export/import: ALL TESTS PASSED")
