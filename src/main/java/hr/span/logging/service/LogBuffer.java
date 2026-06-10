package hr.span.logging.service;

import org.springframework.stereotype.Service;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * ISPRAVLJENI log buffer.
 *
 * Kljucna razlika: prije zapisa CISTI poruku od znakova za prijelom retka (CRLF) i kontrolnih
 * znakova -> sprjecava log injection / forging (CWE-117). U stvarnoj aplikaciji ovo radi
 * logging framework uz strukturirani (npr. JSON) format koji SIEM lako konzumira.
 */
@Service
public class LogBuffer {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private final List<String> lines = Collections.synchronizedList(new ArrayList<>());

    public void write(String level, String message) {
        lines.add(TS.format(LocalTime.now()) + " [" + level + "] " + sanitize(message));
    }

    /** ISPRAVAK (CWE-117): ukloni CRLF i kontrolne znakove da napadac ne moze "izmisliti" retke. */
    private String sanitize(String s) {
        if (s == null) {
            return "";
        }
        // zamijeni nove retke i tabove vidljivim oznakama; makni ostale kontrolne znakove
        String cleaned = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t");
        return cleaned.replaceAll("[\\x00-\\x1F]", "");
    }

    public List<String> all() {
        synchronized (lines) {
            return new ArrayList<>(lines);
        }
    }

    public void clear() {
        lines.clear();
    }
}
