import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class SqlInjectionDetector implements ThreatDetector {

    // Regex case-insensitive pour chercher les patterns d'injection SQL
    private static final Pattern SQLI_PATTERN = Pattern.compile(
        "(?i)(UNION\\s+SELECT|OR\\s+1=1|--|/\\*|\\*/|xp_cmdshell|;\\s*DROP\\s+TABLE)"
    );

    @Override
    public List<Alert> analyze(Map<String, List<LogEntry>> indexByIp) {
        List<Alert> alerts = new ArrayList<>();

        for (Map.Entry<String, List<LogEntry>> entry : indexByIp.entrySet()) {
            String ip = entry.getKey();
            List<LogEntry> logs = entry.getValue();

            for (LogEntry log : logs) {
                // On vérifie si l'URL contient un pattern suspect
                if (SQLI_PATTERN.matcher(log.getUrl()).find()) {
                    alerts.add(new Alert(
                        ip,
                        "Tentative d'injection SQL détectée dans l'URL : " + log.getUrl(),
                        Severity.HIGH,
                        getName(),
                        log.getTimestamp()
                    ));
                }
            }
        }
        return alerts;
    }

    @Override
    public String getName() {
        return "SQL Injection Detector";
    }
}