import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class ScanDetector implements ThreatDetector {

    private static final Pattern SUSPICIOUS_UA = Pattern.compile("(?i)(sqlmap|nikto|nmap|dirbuster|gobuster)");
    private static final Pattern SENSITIVE_PATHS = Pattern.compile("(?i)(/admin|/wp-login\\.php|/\\.env|/phpmyadmin|/config\\.yml|/\\.git/config|/backup\\.sql)");

    @Override
    public List<Alert> analyze(Map<String, List<LogEntry>> indexByIp) {
        List<Alert> alerts = new ArrayList<>();

        for (Map.Entry<String, List<LogEntry>> entry : indexByIp.entrySet()) {
            String ip = entry.getKey();
            List<LogEntry> logs = entry.getValue();
            
            int count404 = 0;

            for (LogEntry log : logs) {
                // Vérification du User-Agent
                if (SUSPICIOUS_UA.matcher(log.getUserAgent()).find()) {
                    alerts.add(new Alert(ip, "Outil de scan détecté : " + log.getUserAgent(), Severity.HIGH, getName(), log.getTimestamp()));
                    break; // On alerte une seule fois par IP pour le UA
                }
                
                // Vérification des chemins sensibles
                if (SENSITIVE_PATHS.matcher(log.getUrl()).find()) {
                    alerts.add(new Alert(ip, "Accès à un fichier sensible : " + log.getUrl(), Severity.HIGH, getName(), log.getTimestamp()));
                    break;
                }
                
                // Comptage des 404 pour la découverte de répertoires
                if (log.getStatusCode() == 404) {
                    count404++;
                }
            }
            
            if (count404 > 20) {
                 alerts.add(new Alert(ip, "Scan de répertoires massif (" + count404 + " erreurs 404)", Severity.MEDIUM, getName(), logs.get(0).getTimestamp()));
            }
        }
        return alerts;
    }

    @Override
    public String getName() {
        return "Scan & Vulnerability Detector";
    }
}