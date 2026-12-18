# CycloneDX schemas for the CBOM validation test

`cbom.test.ts` validates every export against the official CycloneDX 1.6 JSON schema. Put these three files here
(from https://github.com/CycloneDX/specification/tree/master/schema, Apache-2.0):

- `bom-1.6.schema.json`
- `spdx.schema.json`
- `jsf-0.82.schema.json`

Without them the validation test is skipped; the other CBOM tests still run.
