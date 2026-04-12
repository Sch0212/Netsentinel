import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class NetSentinelMain {

    // Méthode pour lire le fichier whitelist.txt
    private static Set<String> loadWhitelist(String filePath) {
        Set<String> whitelist = new HashSet<>();
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = br.readLine()) != null) {
                // Ignorer les lignes vides et les commentaires
                if (!line.trim().isEmpty() && !line.startsWith("#")) {
                    whitelist.add(line.trim());
                }
            }
        } catch (IOException e) {
            System.out.println("Aucun fichier whitelist trouvé, ou erreur de lecture.");
        }
        return whitelist;
    }

    public static void main(String[] args) {
        System.out.println("Démarrage de NetSentinel...");
        LogParser parser = new LogParser();
        
        // 1. On passe sur le fichier d'attaque (fourni pour la séance 3)
        String logFilePath = "access_log_attack.txt"; 
        
        // 2. Chargement de la liste blanche
        Set<String> whitelist = loadWhitelist("whitelist.txt");
        System.out.println(whitelist.size() + " IP(s) chargée(s) depuis la whitelist.");
        
        System.out.println("Analyse du fichier " + logFilePath + " en cours...");
        parser.parseFile(logFilePath);
        
        // Affichage du Dashboard de la séance 1
        parser.displayDashboard();
        
        // --- Séance 2 : Test des détecteurs ---
        System.out.println("\n====== ANALYSE DE SÉCURITÉ ======");
        List<ThreatDetector> detectors = new ArrayList<>();
        
        detectors.add(new SqlInjectionDetector());
        detectors.add(new BruteForceDetector());
        detectors.add(new ScanDetector()); 
        detectors.add(new DdosDetector(parser.getIndexByTimestamp(), parser.getAllEntries()));
        
        List<Alert> allAlerts = new ArrayList<>();
        
        // Exécution de chaque détecteur
        for (ThreatDetector detector : detectors) {
            System.out.println("Exécution de : " + detector.getName() + "...");
            List<Alert> alertsFound = detector.analyze(parser.getIndexByIp());
            
            // --- Séance 3 : Filtrage par Whitelist ---
            for (Alert alert : alertsFound) {
                // Si l'IP n'est PAS dans la whitelist, on garde l'alerte
                if (!whitelist.contains(alert.getIp())) {
                    allAlerts.add(alert);
                }
            }
        }
        
        // --- Séance 3 : Corrélation ---
        AlertCorrelator correlator = new AlertCorrelator();
        allAlerts = correlator.correlate(allAlerts);
        
        System.out.println("\n=== RÉSULTATS DES ALERTES (" + allAlerts.size() + ") ===");
        for (Alert alert : allAlerts) {
            System.out.println(alert);
        }
        
        // --- Séance 3 : Génération du rapport ---
        if (!allAlerts.isEmpty()) {
            ReportGenerator generator = new ReportGenerator();
            // Génère le fichier demandé par le sujet
            generator.generateReport(allAlerts, "rapport_securite.txt"); 
        } else {
            System.out.println("Aucune alerte à reporter.");
        }
    }
}