import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.*;

public class DdosDetector implements ThreatDetector {
    
    private TreeMap<LocalDateTime, List<LogEntry>> indexByTimestamp;
    private List<LogEntry> allEntries;

    public DdosDetector(TreeMap<LocalDateTime, List<LogEntry>> indexByTimestamp, List<LogEntry> allEntries) {
        this.indexByTimestamp = indexByTimestamp;
        this.allEntries = allEntries;
    }

    @Override
    public List<Alert> analyze(Map<String, List<LogEntry>> indexByIp) {
        List<Alert> alerts = new ArrayList<>();
        if (allEntries.isEmpty()) return alerts;

        // Calcul de la durée totale du fichier de log en secondes
        LocalDateTime firstLog = allEntries.get(0).getTimestamp();
        LocalDateTime lastLog = allEntries.get(allEntries.size() - 1).getTimestamp();
        long totalSeconds = ChronoUnit.SECONDS.between(firstLog, lastLog);
        if (totalSeconds == 0) totalSeconds = 1;

        // Moyenne de requêtes par seconde
        double avgRps = (double) allEntries.size() / totalSeconds;

        // 1. Détection DDoS global (CRITICAL)
        for (Map.Entry<LocalDateTime, List<LogEntry>> entry : indexByTimestamp.entrySet()) {
            if (entry.getValue().size() > avgRps * 50) {
                alerts.add(new Alert("GLOBAL", "Volume global critique (>50x la moyenne) : " + entry.getValue().size() + " req/sec", Severity.CRITICAL, getName(), entry.getKey()));
                break; // Une alerte globale suffit
            }
        }

        // 2. Détection par IP (fenêtre de 10 secondes)
        for (Map.Entry<String, List<LogEntry>> entry : indexByIp.entrySet()) {
            String ip = entry.getKey();
            List<LogEntry> logs = entry.getValue();
            logs.sort(Comparator.comparing(LogEntry::getTimestamp));

            for (int i = 0; i < logs.size(); i++) {
                LocalDateTime start = logs.get(i).getTimestamp();
                int count = 0;
                
                for (int j = i; j < logs.size(); j++) {
                    if (ChronoUnit.SECONDS.between(start, logs.get(j).getTimestamp()) <= 10) {
                        count++;
                    } else {
                        break;
                    }
                }
                
                if (count > (avgRps * 10 * 10)) { // 10x la moyenne sur 10 secondes
                    alerts.add(new Alert(ip, "Trafic IP anormal (>10x la moyenne) : " + count + " req en 10s", Severity.HIGH, getName(), start));
                    break;
                }
            }
        }
        return alerts;
    }

    @Override
    public String getName() {
        return "DDoS Detector";
    }
}