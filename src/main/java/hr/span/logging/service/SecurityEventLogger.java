package hr.span.logging.service;

import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A09 - ISPRAVLJENO sigurnosno logiranje i ALARMIRANJE.
 *
 * Zastite:
 *  - CWE-778: logiraju se SVI sigurnosni dogadjaji (uspjeh I neuspjeh) s kontekstom.
 *  - CWE-532: osjetljivi podaci se NE logiraju (lozinke nikad; identifikatori maskirani).
 *  - A09 jezgra: nakon praga neuspjelih prijava generira se ALARM (alerting).
 *  - Audit trag za high-value transakcije.
 */
@Service
public class SecurityEventLogger {

    private static final int ALERT_THRESHOLD = 5;

    private final LogBuffer log;
    private final Map<String, AtomicInteger> failedLogins = new ConcurrentHashMap<>();

    public SecurityEventLogger(LogBuffer log) {
        this.log = log;
    }

    public void loginSuccess(String username, String clientIp) {
        // Bez lozinke! Samo tko, odakle.
        log.write("INFO", "Prijava USPJESNA korisnik=" + username + " ip=" + clientIp);
        failedLogins.remove(username);
    }

    public void loginFailure(String username, String clientIp) {
        // ISPRAVAK (CWE-778): neuspjeh se OBAVEZNO biljezi.
        log.write("WARN", "Prijava NEUSPJESNA korisnik=" + username + " ip=" + clientIp);

        int count = failedLogins.computeIfAbsent(username, k -> new AtomicInteger())
                .incrementAndGet();
        if (count >= ALERT_THRESHOLD) {
            // ISPRAVAK (A09): prag + alarm. U stvarnosti -> SIEM/SOC, e-mail, Slack, blokada.
            log.write("ALERT", "MOGUCI BRUTE FORCE: korisnik=" + username
                    + " ip=" + clientIp + " uzastopnih neuspjeha=" + count);
        }
    }

    /** Audit trag high-value transakcije (integritet/forenzika). */
    public void transaction(String from, String to, int amount, String clientIp) {
        log.write("AUDIT", "PRIJENOS from=" + from + " to=" + maskAccount(to)
                + " iznos=" + amount + "EUR ip=" + clientIp);
    }

    /** Honeytoken: pristup "laznom" nalogu koji nitko legitiman ne koristi -> odmah alarm. */
    public void honeytokenHit(String token, String clientIp) {
        log.write("ALERT", "HONEYTOKEN aktiviran token=" + token + " ip=" + clientIp
                + " (gotovo sigurno napad)");
    }

    /** Maskiranje identifikatora (CWE-532): npr. IBAN/racun -> prikazi samo zadnje 3 znamenke. */
    private String maskAccount(String acc) {
        if (acc == null || acc.length() <= 3) {
            return "***";
        }
        return "***" + acc.substring(acc.length() - 3);
    }
}
