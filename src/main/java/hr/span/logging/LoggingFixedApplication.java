package hr.span.logging;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * OWASP A09:2025 - Security Logging and Alerting Failures: ISPRAVLJENA verzija.
 *
 * Logira SVE sigurnosne dogadjaje (uspjeh i neuspjeh) s kontekstom, maskira osjetljivo,
 * cisti unos prije logiranja (anti log injection), i ALARMIRA nakon praga neuspjelih pokusaja.
 */
@SpringBootApplication
public class LoggingFixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(LoggingFixedApplication.class, args);
    }
}
