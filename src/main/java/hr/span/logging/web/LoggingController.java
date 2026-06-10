package hr.span.logging.web;

import hr.span.logging.service.LogBuffer;
import hr.span.logging.service.SecurityEventLogger;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Map;

@Controller
public class LoggingController {

    private final LogBuffer log;
    private final SecurityEventLogger securityLog;

    private static final Map<String, String> USERS = Map.of("ana", "ana123", "marko", "marko123");
    // Honeytoken: "lazni" nalog koji nijedan stvarni korisnik ne koristi.
    private static final String HONEYTOKEN_USER = "root_backup";

    public LoggingController(LogBuffer log, SecurityEventLogger securityLog) {
        this.log = log;
        this.securityLog = securityLog;
    }

    @GetMapping("/")
    public String home() {
        return "index";
    }

    @GetMapping("/logs")
    public String logs(Model model) {
        model.addAttribute("lines", log.all());
        return "logs";
    }

    @GetMapping("/logs/clear")
    public String clear() {
        log.clear();
        return "redirect:/logs";
    }

    @GetMapping("/login")
    public String login(@RequestParam(required = false) String username,
                        @RequestParam(required = false) String password,
                        HttpServletRequest request,
                        Model model) {
        if (username == null) {
            return "login";
        }
        String ip = request.getRemoteAddr();

        // Honeytoken: svaki pokusaj na ovaj nalog je gotovo sigurno napad.
        if (HONEYTOKEN_USER.equals(username)) {
            securityLog.honeytokenHit(username, ip);
        }

        boolean ok = USERS.containsKey(username) && USERS.get(username).equals(password);
        if (ok) {
            securityLog.loginSuccess(username, ip);     // bez lozinke u logu
            model.addAttribute("message", "Prijava uspjesna.");
        } else {
            securityLog.loginFailure(username, ip);     // ISPRAVAK: neuspjeh se logira + prag/alarm
            model.addAttribute("error", "Neuspjesna prijava.");
        }
        return "login";
    }

    @GetMapping("/transfer")
    public String transfer(@RequestParam(required = false) String to,
                           @RequestParam(required = false) Integer amount,
                           HttpServletRequest request,
                           Model model) {
        if (to != null && amount != null) {
            // ISPRAVAK: audit trag transakcije (maskiran primatelj)
            securityLog.transaction("ana", to, amount, request.getRemoteAddr());
            model.addAttribute("message", "Prebaceno " + amount + " EUR.");
        }
        return "transfer";
    }
}
