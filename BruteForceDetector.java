import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class BruteForceDetector implements ThreatDetector {

    @Override
    public List<Alert> analyze(Map<String, List<LogEntry>> indexByIp) {
        List<Alert> alerts = new ArrayList<>();

        for (Map.Entry<String, List<LogEntry>> entry : indexByIp.entrySet()) {
            String ip = entry.getKey();
            List<LogEntry> logs = entry.getValue();

            // Filtrer uniquement les erreurs d'authentification
            List<LogEntry> failedLogins = logs.stream()
                    .filter(l -> l.getStatusCode() == 401 || l.getStatusCode() == 403)
                    .sorted((l1, l2) -> l1.getTimestamp().compareTo(l2.getTimestamp()))
                    .toList();

            if (failedLogins.size() <= 10) continue;

            // Analyse avec fenêtre glissante de 5 minutes
            for (int i = 0; i < failedLogins.size(); i++) {
                LocalDateTime startTime = failedLogins.get(i).getTimestamp();
                int count = 0;

                for (int j = i; j < failedLogins.size(); j++) {
                    LocalDateTime currentTime = failedLogins.get(j).getTimestamp();
                    long minutesDifference = ChronoUnit.MINUTES.between(startTime, currentTime);
                    
                    if (minutesDifference <= 5) {
                        count++;
                    } else {
                        break; // Fin de la fenêtre de 5 min
                    }
                }

                if (count > 10) {
                    Severity severity = (count > 50) ? Severity.HIGH : Severity.MEDIUM;
                    alerts.add(new Alert(
                        ip, 
                        count + " tentatives échouées en moins de 5 minutes.", 
                        severity, 
                        getName(), 
                        startTime
                    ));
                    break; // Alerte générée pour cette IP, on passe à la suivante
                }
            }
        }
        return alerts;
    }

    @Override
    public String getName() {
        return "Brute-Force Detector";
    }
}