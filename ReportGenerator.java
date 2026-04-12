import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class ReportGenerator {

    public void generateReport(List<Alert> alerts, String outputPath) {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(outputPath))) {
            writer.write("====================================================\n");
            writer.write("          RAPPORT DE SÉCURITÉ NETSENTINEL\n");
            writer.write("====================================================\n\n");

            // 1. Résumé exécutif
            writer.write("1. RÉSUMÉ EXÉCUTIF\n");
            writer.write("------------------\n");
            writer.write("Total des alertes détectées : " + alerts.size() + "\n");
            
            Map<Severity, Long> severityCounts = alerts.stream().collect(Collectors.groupingBy(Alert::getSeverity, Collectors.counting()));
            writer.write("CRITICAL : " + severityCounts.getOrDefault(Severity.CRITICAL, 0L) + "\n");
            writer.write("HIGH     : " + severityCounts.getOrDefault(Severity.HIGH, 0L) + "\n");
            writer.write("MEDIUM   : " + severityCounts.getOrDefault(Severity.MEDIUM, 0L) + "\n");
            writer.write("LOW      : " + severityCounts.getOrDefault(Severity.LOW, 0L) + "\n\n");

            // 2. Timeline
            writer.write("2. TIMELINE DES INCIDENTS\n");
            writer.write("-------------------------\n");
            alerts.sort(Comparator.comparing(Alert::getTimestamp));
            for (Alert alert : alerts) {
                writer.write(alert.getTimestamp() + " | " + alert.getIp() + " | [" + alert.getSeverity() + "] " + alert.getDetectorName() + "\n");
            }
            writer.write("\n");

            // 3. Détail par IP & Recommandations (Blocage)
            writer.write("3. DÉTAIL PAR IP SUSPECTE & RÈGLES DE BLOCAGE\n");
            writer.write("---------------------------------------------\n");
            
            Map<String, List<Alert>> alertsByIp = alerts.stream()
                    .filter(a -> !a.getIp().equals("GLOBAL"))
                    .collect(Collectors.groupingBy(Alert::getIp));

            for (Map.Entry<String, List<Alert>> entry : alertsByIp.entrySet()) {
                String ip = entry.getKey();
                List<Alert> ipAlerts = entry.getValue();
                
                boolean needsBlocking = ipAlerts.stream().anyMatch(a -> a.getSeverity() == Severity.HIGH || a.getSeverity() == Severity.CRITICAL);
                
                writer.write("► IP : " + ip + "\n");
                for (Alert alert : ipAlerts) {
                    writer.write("  - " + alert.getDescription() + "\n");
                }
                
                if (needsBlocking) {
                    writer.write("  [ACTION REQUISE] iptables -A INPUT -s " + ip + " -j DROP\n");
                }
                writer.write("\n");
            }

            System.out.println("Rapport généré avec succès : " + outputPath);

        } catch (IOException e) {
            System.err.println("Erreur lors de la génération du rapport : " + e.getMessage());
        }
    }
}