# Recorded-banner fingerprints

Use `nerva recorded-banner` to classify bytes already captured from a service. Store a maintained rule at `fingerprints/recorded/<product>.json`. The following example uses synthetic recordings shipped in `testdata/recorded-banner/`.

```sh
nerva recorded-banner --rule testdata/recorded-banner/example-service.json --banner testdata/recorded-banner/positive.bin
nerva recorded-banner --rule testdata/recorded-banner/example-service.json --banner - < testdata/recorded-banner/negative.bin
```

The first command prints `{"matched":true,"product":"example-service"}`. The second prints `{"matched":false}`. Both exit successfully. An unreadable file, malformed rule or oversized input exits with an error.

## Version 1

```json
{
  "schema_version": 1,
  "product": "example-service",
  "contains": ["Example-Service/", "ready"]
}
```

| Field | Meaning |
| --- | --- |
| `schema_version` | The integer `1`. |
| `product` | One to 64 lowercase ASCII letters, digits or hyphens, beginning with a letter or digit. |
| `contains` | One to 16 distinct, nonblank string literals, each at most 256 UTF-8 bytes. |

Each rule is one UTF-8 JSON object of at most 16 KiB. Field names are case-sensitive. Unknown and duplicate fields are errors. Every literal must appear somewhere in the banner for a match. Literal comparisons are byte-for-byte and may appear in any order. Punctuation, including wildcard and regular expression characters, matches itself. The banner may contain any bytes up to 1 MiB.
