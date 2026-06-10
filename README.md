# A09:2025 Security Logging and Alerting Failures — ISPRAVLJENA verzija

Ista aplikacija kao `a09-logging-vulnerable`, ali s ispravnim logiranjem i alarmiranjem.
Princip: **bez traga nema detekcije** — logiraj sve, maskiraj osjetljivo, alarmiraj na prag.

## Pokretanje

```bash
mvn spring-boot:run
```
Aplikacija: <http://localhost:8080>. (Oba projekta dijele port 8080 — pokreći jedan po jedan.)

## Pregled ispravaka

| # | Propust | Ispravak | Datoteka |
|---|---------|----------|----------|
| 1 | Samo uspjeh se logira | Logira se i uspjeh i **neuspjeh** s kontekstom (tko, odakle) | `service/SecurityEventLogger.java` |
| 2 | Lozinka u logu | Lozinka se **nikad** ne logira; identifikatori maskirani | `service/SecurityEventLogger.java` |
| 3 | Log injection (CRLF) | Unos se **čisti** prije zapisa (CRLF/kontrolni znakovi neutralizirani) | `service/LogBuffer.java` |
| 4 | Nema alarmiranja | **Prag + ALERT** nakon 5 neuspjeha; honeytoken nalog | `service/SecurityEventLogger.java` |
| 5 | Transakcije bez traga | **Audit** zapis transakcije (maskiran primatelj) | `service/SecurityEventLogger.java` |

## Provjera (otvori Log pregled nakon svake akcije)

```text
5+ krivih prijava   → svaki WARN zabilježen; nakon praga se pojavi ALERT
uspješna prijava    → INFO bez lozinke
CRLF u imenu        → \n se neutralizira; nema lažnih redaka
korisnik root_backup→ honeytoken → odmah ALERT
prijenos novca      → AUDIT zapis s maskiranim primateljem
```

## Tehnike (mapirane na OWASP „How to prevent")

- Logiraj **sve** sigurnosne kontrole (uspjeh i neuspjeh) s dovoljno konteksta za forenziku.
- **Ne logiraj** osjetljivo (lozinke, tokeni, PII/PHI); maskiraj identifikatore (CWE-532).
- **Kodiraj/čisti** podatke u logu da spriječiš injection na log/monitoring sustave (CWE-117).
- **Prag + alarm + eskalacija**: sumnjivo ponašanje diže alarm (SIEM/SOC, playbook).
- **Honeytokens** kao zamke s gotovo nula lažnih pozitiva.
- Audit trag transakcija s kontrolom integriteta (append-only); "fail closed" uz rollback.

## Napomene
- Ovdje je log in-memory radi demoa. U produkciji ide kroz logging framework (SLF4J/Logback) u
  strukturiranom formatu (JSON) prema SIEM-u (npr. ELK stack), s integritetom (append-only,
  potpisi) i backupom.
- "ALERT" je ovdje samo redak u logu; u stvarnosti pokreće obavijest (e-mail/Slack/SOC) i akciju
  (npr. privremena blokada — povezano s A07 throttlingom).
