import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public class AlertCorrelator {

    public List<Alert> correlate(List<Alert> rawAlerts) {
        // Grouper les alertes par IP (sauf les alertes globales comme le DDoS global)
        Map<String, List<Alert>> alertsByIp = rawAlerts.stream()
                .filter(a -> !a.getIp().equals("GLOBAL"))
                .collect(Collectors.groupingBy(Alert::getIp));

        for (Map.Entry<String, List<Alert>> entry : alertsByIp.entrySet()) {
            List<Alert> ipAlerts = entry.getValue();
            
            // Compter combien de détecteurs différents cette IP a déclenchés
            Set<String> uniqueDetectors = ipAlerts.stream()
                    .map(Alert::getDetectorName)
                    .collect(Collectors.toSet());
            
            int detectorCount = uniqueDetectors.size();

            // Règle de corrélation
            if (detectorCount >= 2) {
                for (Alert alert : ipAlerts) {
                    if (detectorCount >= 3) {
                        alert.setSeverity(Severity.CRITICAL); // 3+ détecteurs = CRITICAL
                    } else if (detectorCount == 2) {
                        // 2 détecteurs = sévérité +1 niveau
                        if (alert.getSeverity() == Severity.LOW) alert.setSeverity(Severity.MEDIUM);
                        else if (alert.getSeverity() == Severity.MEDIUM) alert.setSeverity(Severity.HIGH);
                        else if (alert.getSeverity() == Severity.HIGH) alert.setSeverity(Severity.CRITICAL);
                    }
                }
            }
        }
        return rawAlerts;
    }
}