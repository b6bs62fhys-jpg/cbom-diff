# cbom-diff

**CBOM-Diff- und Policy-Engine für die Post-Quanten-Migration.** `cbom-diff` vergleicht zwei **CycloneDX-1.6/1.7-CBOMs** (Cryptography Bill of Materials) und beantwortet für jeden Pull Request:

- Welche Kryptografie ist **neu hinzugekommen oder entfernt** worden?
- Verstößt sie gegen **BSI TR-02102**, **CNSA 2.0** oder eine **eigene Unternehmens-Policy**?
- Wie hat sich der **Quantum-Readiness-Score (0–100)** verändert?
- Welche Assets sind durch **Harvest Now, Decrypt Later (HNDL)** heute schon gefährdet (Mosca-Ungleichung)?
- **Was ist konkret zu tun?** Zu jedem Befund gibt es eine Remediation-Empfehlung.

Die Ergebnisse gibt es als Text, JSON, **SARIF 2.1.0** (GitHub Code Scanning) oder **Markdown** (PR-Kommentar). Dazu kommt eine fertige **GitHub Action**.

- Python ≥ 3.10, **keine Laufzeit-Abhängigkeiten** (nur Standardbibliothek)
- Deterministisch und offline, keine Netzwerkzugriffe
- Abwärtskompatibel zu cbom-diff 0.1: gleiche Flags, gleiche Exit-Codes, gleiche JSON-Felder

---

## Inhalt

1. [Installation](#installation)
2. [Schnellstart](#schnellstart)
3. [Architektur](#architektur)
4. [CBOM-Parser (CycloneDX 1.6/1.7)](#cbom-parser-cyclonedx-1617)
5. [Policy-Profile](#policy-profile)
6. [Quantum-Readiness-Score, HNDL und Mosca](#quantum-readiness-score-hndl-und-mosca)
7. [Ausgabeformate](#ausgabeformate)
8. [GitHub Action und SARIF](#github-action-und-sarif)
9. [CLI-Referenz und Exit-Codes](#cli-referenz-und-exit-codes)
10. [Entwicklung](#entwicklung)

---

## Installation

```bash
pip install .
```

Für die Entwicklung mit Tests:

```bash
pip install -e ".[test]"
pytest -v
```

Danach stehen `cbom-diff` und `python -m cbom_diff` zur Verfügung.

## Schnellstart

```bash
# Klassischer PQC-Diff (wie in 0.1), mit Gate gegen Regressionen
cbom-diff baseline.cbom.json current.cbom.json --fail-on-regression

# Prüfung nach BSI TR-02102, Abbruch bei neuen Befunden ab "high"
cbom-diff baseline.cbom.json current.cbom.json --policy bsi-tr-02102 --fail-on-policy --fail-severity high

# CNSA 2.0, SARIF für GitHub Code Scanning und Markdown für den PR in einem Lauf
cbom-diff baseline.cbom.json current.cbom.json --policy nist-cnsa-2.0 \
  --sarif-output cbom.sarif --markdown-output cbom.md

# Eigene Policy, Mindest-Score 60, Score darf nicht sinken
cbom-diff baseline.cbom.json current.cbom.json --policy-file examples/policies/custom-example.json \
  --min-score 60 --fail-on-score-drop
```

Beispiel (Auszug aus `--format text`, Fixtures unter `tests/fixtures/enterprise_*.json`):

```
  Quantum-Readiness-Score: 31 -> 53 (delta +22)
  Policy profile: default
  HNDL risk (current): high 4, medium 1, low 3 | Mosca X+Y=15 vs Z=12 -> AT RISK

  New findings: 9
    [CRITICAL] CBOM-KEY-COMPROMISED: server-rsa-key is compromised (NIST SP 800-57) @ deploy/keys/server.pem
               HNDL: high | fix: Revoke and rotate the key immediately; re-protect affected data (NIST SP 800-57)
    [HIGH    ] CBOM-CERT-EXPIRED: certificate CN=partner.acme.example expired on 2026-01-01 @ deploy/certs/partner.crt
               HNDL: low | fix: Renew the certificate and automate rotation (e.g. ACME)
    [HIGH    ] CBOM-TLS-VERSION: TLS [proto/tls-partner] uses TLS 1.1; minimum is TLS 1.2 @ deploy/nginx/partner.conf
               HNDL: high | fix: Configure TLS 1.3 with hybrid group X25519MLKEM768
    ...
```

## Architektur

```
                 ┌────────────────┐
 baseline.json ─▶│                │   ┌──────────────┐   ┌──────────────┐
                 │ engine.py      │──▶│ parser.py    │──▶│ policies.py  │──┐
 current.json ──▶│ load, legacy   │   │ 4 asset types│   │ default/BSI/ │  │
                 │ diff, classify │   │ deps graph   │   │ CNSA/custom  │  │
                 └────────────────┘   └──────┬───────┘   └──────────────┘  │
                                             │                             ▼
                                             │   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
                                             └──▶│ scoring.py   │──▶│ analysis.py  │──▶│ reporters.py │
                                                 │ score, HNDL, │   │ findings diff│   │ text / json /│
                                                 │ Mosca, fixes │   │ new/resolved │   │ sarif / md   │
                                                 └──────────────┘   └──────────────┘   └──────┬───────┘
                                                                                              ▼
                                                                                    cli.py (Gates, Exit-Codes)
```

| Modul | Aufgabe |
|---|---|
| `engine.py` | Laden und Validieren, Namensnormalisierung, PQC-Klassifikation, Algorithmen-Diff aus 0.1 (`added_*`/`removed_*`) |
| `parser.py` | Erfasst alle vier CBOM-Asset-Typen, löst Referenzen und den `dependencies`-Graph auf, erkennt ECB/CBC/Padding, Kurven und Schlüssellängen |
| `policies.py` | Regelkatalog (`CBOM-*`), deklarative Policy-Specs, Profile `default`, `bsi-tr-02102`, `nist-cnsa-2.0`, `custom` |
| `scoring.py` | Quantum-Readiness-Score, HNDL-Gewichtung, Mosca, Remediation-Empfehlungen |
| `analysis.py` | Führt alles zusammen: Befunde aus Baseline und Current werden als `new`, `resolved` oder `persisting` gegeneinander abgeglichen |
| `reporters.py` | Text, JSON (Schema 2.0), SARIF 2.1.0, Markdown |
| `cli.py` | Argumente, Gates, Exit-Codes, Ausgabedateien |

**Befund-Diff:** Ein Befund ist eindeutig durch `(rule_id, Asset-Fingerprint)` bestimmt. Der Fingerprint ist wie in 0.1 `(algorithm_name_normalized, primitive, location_or_bom_ref)`. Damit lassen sich Befunde über zwei Scans stabil vergleichen, auch wenn sich `bom-ref`-UUIDs ändern.

## CBOM-Parser (CycloneDX 1.6/1.7)

Ausgewertet werden Komponenten mit `type: "cryptographic-asset"` sowie der von manchen Generatoren genutzte Typ `crypto-asset`, auch verschachtelt (`components[].components[]`). Fehlen beide, greift der Fallback auf alle Komponenten mit `cryptoProperties`.

| `assetType` | Ausgewertete Felder | Erkennt |
|---|---|---|
| `algorithm` | `primitive`, `variant`, `algorithmFamily`, `parameterSetIdentifier`, `mode`, `padding`, `ellipticCurve` (1.7) / `curve` (1.6), `nistQuantumSecurityLevel` | PQC-Klasse, Schlüssel- und Kurvengröße, **ECB-Falle** (z. B. `AES-256-ECB`), **PKCS#1 v1.5** (z. B. `RSA-PKCS1-1.5`), **CBC ohne MAC**, Hybride wie `X25519MLKEM768` |
| `certificate` | `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`, `subjectPublicKeyRef` | abgelaufene oder noch nicht gültige Zertifikate, schwache oder quantenverwundbare Signatur- und Schlüsselalgorithmen, Schlüssellänge über `subjectPublicKeyRef` → Schlüsselmaterial → `algorithmRef` |
| `protocol` | `type`, `version`, `cipherSuites[].name/algorithms/tlsGroups`, `tlsGroups` | SSLv2/v3, TLS 1.0/1.1, DTLS-Zuordnung, schwache Suites (RC4, 3DES, NULL, EXPORT, anon, MD5), fehlende hybride Gruppe, SSH-1 |
| `related-crypto-material` | `type` (key, private-key, secret-key, token, password, …), `size`, `state` (NIST SP 800-57), `algorithmRef`, `expirationDate`, `value` | `compromised`, `deactivated`/`suspended`/`destroyed`, abgelaufene Kryptoperioden, zu kurze Schlüssel, **hartkodierte Secrets** |

**Abhängigkeitsgraph (`dependencies`):** Ein Asset gilt als

- `used`, wenn es in einem `dependsOn` vorkommt oder von einem anderen Krypto-Asset referenziert wird (Zertifikat → Signaturalgorithmus, Cipher Suite → Algorithmus);
- `implemented`, wenn es nur über `provides` einer Bibliothek bereitsteht. Beispiel: OpenSSL stellt MD5 bereit, die Anwendung nutzt es aber nicht;
- `unknown`, wenn das Dokument dazu keine Angaben enthält. Das wird wie „verwendet“ behandelt.

Befunde zu reinen `implemented`-Assets werden um **eine Severity-Stufe herabgestuft** und im Score nur mit 25 % gewichtet. Mit `"ignore_implemented_only": true` lassen sie sich ganz ausblenden.

Datumsangaben werden als ISO 8601 gelesen (`2026-01-01`, `…T12:00:00Z`, mit Offset). Ungültige Datumsangaben, unaufgelöste Referenzen, doppelte `bom-ref`s und unbekannte `assetType`s erzeugen Warnungen auf stderr, brechen den Lauf aber nicht ab.

## Policy-Profile

Auswahl mit `--policy <profil>`. Alle Profile sind **deklarative JSON-Specs**. Die Dateien unter [`examples/policies/`](examples/policies/) sind exakt die eingebauten Profile, ein Test stellt das sicher.

| Regel | `default` | `bsi-tr-02102` | `nist-cnsa-2.0` |
|---|---|---|---|
| Kaputte Algorithmen (MD5, SHA-1, DES, 3DES, RC4, RSA ≤ 1024) | critical | critical | critical |
| Quantenverwundbar (RSA, ECC, DH, DSA, …) | medium | medium | **high** |
| Allowlist | – | – | AES-256, SHA-384/512, HMAC-SHA-384/512, ML-KEM-1024, ML-DSA-87, SLH-DSA, LMS, XMSS |
| Mindest-Schlüssellängen | – | RSA/DH/DSA ≥ 3000, ECC ≥ 250 | (über Allowlist) |
| ECB / PKCS#1 v1.5 | high | high | high |
| CBC nur mit MAC | – | high | – |
| Hybrid-Pflicht (Key-Exchange und Signatur) | – | high (klassisch) / medium (reines PQC); SLH-DSA, XMSS, LMS ausgenommen | – |
| TLS-Mindestversion | 1.2 | 1.2 | **1.3** |
| TLS ohne PQC-Gruppe | medium | high | high |
| TLS-Gruppen- und Suite-Allowlist | – | – | `*MLKEM1024*`, `TLS_AES_256_GCM_SHA384` |
| Zertifikate, Schlüsselmaterial, Secrets | ✓ | ✓ | ✓ |

### Regelkatalog

| Regel-ID | Standard-Severity | Bedeutung |
|---|---|---|
| `CBOM-BROKEN-ALG` | critical | Heute gebrochener Algorithmus |
| `CBOM-QV-ALG` | medium | Durch Shor gebrochen (quantenverwundbar) |
| `CBOM-WEAK-MODE` | high | Unsicherer Modus (ECB), auch bei AES-256 |
| `CBOM-WEAK-PADDING` | high | RSA PKCS#1 v1.5 |
| `CBOM-CBC-NO-MAC` | high | CBC ohne Encrypt-then-MAC |
| `CBOM-KEY-SIZE` / `CBOM-KEY-SIZE-UNKNOWN` | high / low | Unter Policy-Minimum bzw. nicht deklariert |
| `CBOM-HYBRID-REQUIRED` / `CBOM-PQC-NOT-HYBRID` | high / medium | Hybrid-Pflicht verletzt |
| `CBOM-ALG-NOT-ALLOWED` / `CBOM-ALG-FORBIDDEN` | high | Allowlist bzw. verbotenes Muster |
| `CBOM-TLS-VERSION` | high (SSL: critical) | Unter Mindestversion |
| `CBOM-TLS-NO-PQC-GROUP` | medium | Keine hybride oder PQC-Gruppe, daher HNDL-Risiko |
| `CBOM-TLS-WEAK-SUITE` / `CBOM-TLS-SUITE-NOT-ALLOWED` / `CBOM-TLS-GROUP-NOT-ALLOWED` | high | Cipher Suites und Gruppen |
| `CBOM-SSH-VERSION` | high | SSH-1 |
| `CBOM-CERT-EXPIRED` / `CBOM-CERT-NOT-YET-VALID` | high / medium | Gültigkeitszeitraum (Stichtag: `--reference-date`) |
| `CBOM-CERT-WEAK-SIG` / `CBOM-CERT-QV` | critical / medium | Schwache bzw. quantenverwundbare Zertifikatsalgorithmen |
| `CBOM-KEY-COMPROMISED` / `CBOM-KEY-INACTIVE` / `CBOM-KEY-EXPIRED` | critical / medium / medium | NIST SP 800-57 Key States |
| `CBOM-KEY-WEAK-SIZE` | high | RSA/DH/DSA < 2048, ECC < 224, symmetrisch < 128 |
| `CBOM-HARDCODED-SECRET` | high | Password, Token oder Secret mit literalem `value` |

### Eigene Policy (`--policy-file`)

```json
{
  "schema": "cbom-diff/policy/v1",
  "extends": "default",
  "name": "acme-corp-2027",
  "description": "Hybrid key exchange mandatory, no RSA below 3072 bit.",
  "allowed": [],
  "forbidden": [
    {"pattern": "*SHA1*", "severity": "critical", "reason": "SHA-1 banned since 2017"},
    "RC4*"
  ],
  "require_hybrid": ["key-exchange", "X25519", "ECDH*"],
  "hybrid_exempt": ["SLH-DSA*"],
  "min_key_sizes": {"RSA": 3072, "DH": 3072, "ECC": 256},
  "min_tls_version": "1.2",
  "cbc_requires_mac": true,
  "ignore_implemented_only": true,
  "severity_overrides": {"CBOM-QV-ALG": "low"}
}
```

| Schlüssel | Typ | Bedeutung |
|---|---|---|
| `extends` | Profilname | Erbt alle Werte eines eingebauten Profils |
| `classification` | bool | PQC-Klassifikationsbefunde (`BROKEN`, `QV`) erzeugen |
| `allowed` | Glob-Liste | Allowlist; ist sie nicht leer, ist alles andere verboten |
| `forbidden` | Liste aus Glob oder `{pattern, severity, reason}` | Verbotene Algorithmen |
| `require_hybrid` | Liste | Gruppen `key-exchange` und `signature` oder Algorithmus-Globs, die hybrid sein müssen |
| `hybrid_exempt` | Glob-Liste | Ausnahmen von der Hybrid-Pflicht |
| `min_key_sizes` | `{RSA, DH, DSA, ECC}` | Mindestlängen in Bit (ECC: Kurvengröße) |
| `flag_unknown_key_size` | bool | Fehlende Schlüssellängen melden |
| `forbidden_modes` / `forbidden_paddings` | Glob-Liste | z. B. `["ECB"]`, `["PKCS1V15"]` |
| `cbc_requires_mac` | bool | CBC nur mit MAC am selben Ort |
| `min_tls_version` | `"1.2"`, `"1.3"` | TLS-Mindestversion |
| `tls_require_pqc_group` | bool | Hybride oder PQC-Gruppe verpflichtend |
| `tls_allowed_groups` / `tls_allowed_cipher_suites` | Glob-Liste | TLS-Allowlists |
| `ignore_implemented_only` | bool | Nur bereitgestellte, ungenutzte Assets ignorieren |
| `severity_overrides` | `{rule_id: severity}` | Severity je Regel anpassen |
| `remediation_profile` | `default` \| `bsi` \| `cnsa` | Zielalgorithmen der Empfehlungen |

Glob-Muster ignorieren Groß- und Kleinschreibung sowie Trennzeichen: `AES-256*` passt auf `aes_256_gcm`. Unbekannte Schlüssel, falsche Typen oder ungültige Severities führen zu Exit-Code 2.

## Quantum-Readiness-Score, HNDL und Mosca

**Score (0–100):** `round(100 · Σ wᵢ·rᵢ / Σ wᵢ)` über alle Krypto-Assets. Er ist deterministisch und hängt bewusst **nicht vom Policy-Profil ab**, damit Teams und Profile vergleichbar bleiben.

| Readiness `rᵢ` | Wert |
|---|---|
| PQC / starke Symmetrie | 1.0 |
| nicht klassifiziert | 0.6 |
| quantenverwundbar | 0.25 |
| kaputt | 0.0 |
| je Hygiene-Befund (ECB, Padding, Ablauf, …) | × 0.5 (high), × 0.85 (medium), 0 (critical) |

| HNDL-Gewicht `wᵢ` | Wert |
|---|---|
| Key-Agreement, KEM, PKE, TLS-Protokolle | 3.0 |
| Geheimes Schlüsselmaterial | 2.0 |
| Signaturen, Zertifikate, symmetrische Chiffren | 1.5 |
| Hashes, MACs, KDFs | 1.0 |
| nur `implemented` (nicht verwendet) | × 0.25 |

Ein leeres CBOM hat Score 100. `score_delta = current_score − baseline_score`.

**HNDL-Risiko** je Asset (`none`, `low`, `medium`, `high`): Vertraulichkeits-Assets (Schlüsselaustausch, PKE, TLS, geheimes Schlüsselmaterial) mit quantenverwundbarer Kryptografie sind `high`, wenn **Moscas Ungleichung X + Y > Z** gilt:

| Parameter | Flag | Standard |
|---|---|---|
| X: Schutzdauer der Daten | `--data-shelf-life` | 10 Jahre |
| Y: Migrationsdauer | `--migration-time` | 5 Jahre |
| Z: Jahre bis zum CRQC | `--crqc-years` | 12 Jahre |

Signaturen sind kein HNDL-Ziel und gelten als `low`. Ausnahme: Zertifikate, die über den Z-Horizont hinaus gültig sind, werden als `medium` eingestuft.

**Remediation:** Jeder Befund erhält eine konkrete Empfehlung, abhängig vom Profil:

| Fall | `default` | `bsi` | `cnsa` |
|---|---|---|---|
| Key-Exchange / PKE (z. B. `RSA-2048`) | `X25519MLKEM768` | hybrid ECDH P-384/brainpoolP384r1 + ML-KEM-1024 | ML-KEM-1024 |
| Signatur | `Ed25519 + ML-DSA-65` oder SLH-DSA | hybrid ECDSA-P384 + ML-DSA-87 oder SLH-DSA/XMSS/LMS | ML-DSA-87 (LMS/XMSS für Firmware) |
| TLS | TLS 1.3 + X25519MLKEM768 | TLS 1.3/1.2 + hybride ML-KEM-Gruppe | TLS 1.3 + ML-KEM-1024 |

Gleiche Empfehlungen werden im **Remediation-Plan** zusammengefasst und nach Severity sortiert.

## Ausgabeformate

`--format text|json|sarif|markdown`, Ausgabe auf stdout oder mit `-o DATEI` in eine Datei. Weitere Formate lassen sich im selben Lauf schreiben: `--json-output`, `--sarif-output`, `--markdown-output`.

| Format | Inhalt |
|---|---|
| `text` | Algorithmen-Diff aus 0.1, Score und Delta, Policy-Profil, HNDL/Mosca, neue/behobene/bestehende Befunde mit Remediation, Remediation-Plan, Gate-Ergebnis |
| `json` | Alle Felder aus 0.1 (`summary`, `added_*`, `removed_*`, `unchanged_count`, `policy`), dazu `schema_version` (`2.0`), `policy_profile`, `baseline_score`, `current_score`, `score_delta`, `scores`, `findings` (mit `status`), `findings_summary`, `remediations`, `hndl`, `badge` (shields.io-Endpoint-Format), `assets`, `warnings` |
| `sarif` | SARIF 2.1.0: Regeln mit `security-severity`, Ergebnisse mit Quelldatei und Zeile aus `evidence.occurrences`; fehlt beides, zeigt der Eintrag auf die Zeile der `bom-ref` im CBOM. Dazu `partialFingerprints` und `baselineState`. Standardmäßig nur **neue** Befunde, mit `--sarif-all` auch bestehende |
| `markdown` | PR-Kommentar mit Marker `<!-- cbom-diff:report -->`, Delta-Badge-Text, Kennzahlentabelle, klappbaren `<details>`-Abschnitten für neue, behobene und bestehende Befunde, Remediation-Plan und Mosca |

> **Hinweis zu `policy` im JSON:** Das Feld behält seine Bedeutung aus 0.1 (`{"violated", "violations"}` = Gate-Ergebnis). Das gewählte Profil steht in `policy_profile`.

## GitHub Action und SARIF

Die Composite Action [`action.yml`](action.yml) installiert cbom-diff und schreibt JSON, SARIF und Markdown. Sie hängt den Markdown-Bericht an die Job-Zusammenfassung, lädt SARIF zu Code Scanning hoch und setzt den Job erst danach auf rot. So erscheinen die Annotationen auch bei Verstößen.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  # ... CBOMs für Base und Head erzeugen ...
  - uses: b6bs62fhys-jpg/cbom-diff@v0.2.0
    id: cbom
    with:
      baseline: cbom-baseline.json
      current: cbom-current.json
      policy: bsi-tr-02102          # oder: policy-file: .github/crypto-policy.json
      fail-on-regression: "true"
      fail-on-policy: "true"
      fail-severity: high
      min-score: "60"
  - run: echo "Score ${{ steps.cbom.outputs.score }} (${{ steps.cbom.outputs.score-delta }})"
```

| Input | Standard | Bedeutung |
|---|---|---|
| `baseline`, `current` | – | Pfade zu den CBOMs |
| `policy` / `policy-file` | `default` / – | Profil bzw. eigene Policy |
| `fail-on-regression`, `fail-on-broken`, `fail-on-policy`, `fail-on-score-drop` | `true`, `false`, `false`, `false` | Gates |
| `fail-severity`, `min-score` | `high`, – | Gate-Schwellen |
| `output-dir` | `cbom-diff-report` | Zielordner der Berichte |
| `upload-sarif`, `step-summary` | `true`, `true` | SARIF-Upload, Job-Zusammenfassung |
| `python-version` | `3.12` | Python für die Action |

Outputs: `exit-code`, `score`, `score-delta`, `new-findings`, `json-file`, `sarif-file`, `markdown-file`.

Ein vollständiger Workflow mit PR-Kommentar steht unter [`examples/github-workflow.yml`](examples/github-workflow.yml). Alle Action-Inputs werden über Umgebungsvariablen und nicht per Inline-Interpolation an die Shell übergeben, um Script-Injection zu vermeiden.

## CLI-Referenz und Exit-Codes

```
cbom-diff <baseline.json> <current.json>
          [--format text|json|sarif|markdown] [-o FILE]
          [--json-output FILE] [--sarif-output FILE] [--markdown-output FILE] [--sarif-all]
          [--policy default|bsi-tr-02102|nist-cnsa-2.0|custom] [--policy-file FILE]
          [--reference-date DATE] [--list-policies]
          [--fail-on-regression] [--fail-on-broken]
          [--fail-on-policy] [--fail-severity low|medium|high|critical]
          [--min-score N] [--fail-on-score-drop]
          [--data-shelf-life X] [--migration-time Y] [--crqc-years Z]
```

| Gate | Exit 1, wenn … |
|---|---|
| `--fail-on-regression` | `added_vulnerable` oder `added_broken` > 0 (unverändert seit 0.1) |
| `--fail-on-broken` | `added_broken` > 0 (unverändert seit 0.1) |
| `--fail-on-policy` | neue Policy-Befunde mit Severity ≥ `--fail-severity` (Standard `low`) |
| `--min-score N` | `current_score` < N |
| `--fail-on-score-drop` | `score_delta` < 0 |

| Exit-Code | Bedeutung |
|---|---|
| `0` | Erfolg, kein Gate verletzt |
| `1` | Gate verletzt (siehe oben) |
| `2` | Datei nicht gefunden, ungültiges JSON, kein CycloneDX-Dokument, ungültige Policy-Datei, ungültiges Datum, Ausgabedatei nicht schreibbar oder fehlerhafte Argumente |

`--help`, `--version` und `--list-policies` beenden sich mit `0`. Ohne `--reference-date` gilt der aktuelle Zeitpunkt (UTC) als Stichtag für Zertifikate und Schlüssel. Für reproduzierbare CI-Läufe empfiehlt sich ein festes Datum.

### CycloneDX-Kompatibilität

- JSON-Format von CycloneDX **1.6** und **1.7** (`bomFormat: "CycloneDX"`). Ältere oder fehlende `specVersion` erzeugen eine Warnung.
- 1.7-Felder wie `ellipticCurve` und `algorithmFamily` werden gelesen, das 1.6-Feld `curve` bleibt unterstützt.
- Eine Schema-Validierung findet nicht statt; dafür eignet sich z. B. `cyclonedx-cli validate`.

## Entwicklung

```bash
pip install -e ".[test]"
pytest -v
```

Die Tests liegen unter `tests/`: `test_engine.py`, `test_cli.py`, `test_parser.py`, `test_policies.py`, `test_scoring.py`, `test_reporters.py`. Gemeinsame CBOM-Builder stehen in `conftest.py`, realistische Beispiel-CBOMs unter `tests/fixtures/`. Die CI (`.github/workflows/ci.yml`) läuft auf Ubuntu und macOS mit Python 3.10 und 3.12. Sie startet alle Formate und Profile als Smoke-Test und prüft die Composite Action selbst.

## Lizenz

MIT
