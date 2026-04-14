import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class NetSentinelTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        runTest("Parsing correct d'une ligne de log", NetSentinelTest::testLogParsing);
        runTest("15 requêtes 401 en 2 min => brute-force", NetSentinelTest::testBruteForceDetection);
        runTest("URL contenant ' OR 1=1 => SQL injection", NetSentinelTest::testSqlInjectionDetection);
        runTest("IP whitelistée => aucune alerte retenue", NetSentinelTest::testWhitelistFiltering);
        runTest("Corrélation => augmentation de sévérité", NetSentinelTest::testAlertCorrelation);

        System.out.println("\n==============================");
        System.out.println("Tests réussis : " + passed);
        System.out.println("Tests échoués : " + failed);
        System.out.println("==============================");
    }

    private static void runTest(String testName, TestMethod testMethod) {
        try {
            testMethod.run();
            passed++;
            System.out.println("[OK] " + testName);
        } catch (AssertionError | Exception e) {
            failed++;
            System.out.println("[FAIL] " + testName + " -> " + e.getMessage());
        }
    }

    @FunctionalInterface
    interface TestMethod {
        void run() throws Exception;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (expected == null && actual == null) return;
        if (expected != null && expected.equals(actual)) return;
        throw new AssertionError(message + " | attendu=" + expected + ", obtenu=" + actual);
    }

    // Test 1 : Vérifier le parsing correct d'une ligne de log
    private static void testLogParsing() throws IOException {
        String logLine = "192.168.1.45 - - [15/Mar/2025:10:23:45 +0100] \"GET /index.html HTTP/1.1\" 200 5423 \"-\" \"Mozilla/5.0\"";

        File tempFile = File.createTempFile("netsentinel_test_", ".txt");
        try (FileWriter writer = new FileWriter(tempFile)) {
            writer.write(logLine + System.lineSeparator());
        }

        LogParser parser = new LogParser();
        parser.parseFile(tempFile.getAbsolutePath());

        assertEquals(1, parser.getAllEntries().size(), "Le parser doit lire 1 entrée");

        LogEntry entry = parser.getAllEntries().get(0);
        assertEquals("192.168.1.45", entry.getIp(), "IP incorrecte");
        assertEquals("-", entry.getUser(), "Utilisateur incorrect");
        assertEquals("GET", entry.getMethod(), "Méthode HTTP incorrecte");
        assertEquals("/index.html", entry.getUrl(), "URL incorrecte");
        assertEquals(200, entry.getStatusCode(), "Code HTTP incorrect");
        assertEquals(5423, entry.getSize(), "Taille incorrecte");
        assertEquals("Mozilla/5.0", entry.getUserAgent(), "User-Agent incorrect");

        tempFile.delete();
    }

    // Test 2 : Vérifier qu'une séquence de 15 requêtes 401 en 2 min déclenche une alerte brute-force
    private static void testBruteForceDetection() {
        String ip = "10.0.0.99";
        List<LogEntry> logs = new ArrayList<>();
        LocalDateTime start = LocalDateTime.of(2025, 3, 15, 10, 0, 0);

        for (int i = 0; i < 15; i++) {
            logs.add(new LogEntry(
                    ip,
                    "admin",
                    start.plusSeconds(i * 8),
                    "POST",
                    "/login",
                    401,
                    0,
                    "curl/7.68"
            ));
        }

        Map<String, List<LogEntry>> indexByIp = new HashMap<>();
        indexByIp.put(ip, logs);

        BruteForceDetector detector = new BruteForceDetector();
        List<Alert> alerts = detector.analyze(indexByIp);

        assertTrue(!alerts.isEmpty(), "Une alerte brute-force devait être générée");
        assertEquals(ip, alerts.get(0).getIp(), "IP de l'alerte incorrecte");
        assertEquals(Severity.MEDIUM, alerts.get(0).getSeverity(), "La sévérité attendue est MEDIUM");
    }

    // Test 3 : Vérifier qu'une URL contenant "' OR 1=1" déclenche une alerte SQL injection
    private static void testSqlInjectionDetection() {
        String ip = "203.0.113.50";
        List<LogEntry> logs = new ArrayList<>();

        logs.add(new LogEntry(
                ip,
                "-",
                LocalDateTime.of(2025, 3, 15, 10, 24, 15),
                "GET",
                "/search?q=' OR 1=1--",
                200,
                0,
                "sqlmap/1.5"
        ));

        Map<String, List<LogEntry>> indexByIp = new HashMap<>();
        indexByIp.put(ip, logs);

        SqlInjectionDetector detector = new SqlInjectionDetector();
        List<Alert> alerts = detector.analyze(indexByIp);

        assertTrue(!alerts.isEmpty(), "Une alerte SQL injection devait être générée");
        assertEquals(ip, alerts.get(0).getIp(), "IP de l'alerte incorrecte");
        assertEquals(Severity.HIGH, alerts.get(0).getSeverity(), "La sévérité attendue est HIGH");
    }

    // Test 4 : Vérifier qu'une IP whitelistée ne génère pas d'alerte retenue
    private static void testWhitelistFiltering() {
        List<Alert> alerts = new ArrayList<>();
        alerts.add(new Alert(
                "192.168.1.1",
                "Tentative d'injection SQL",
                Severity.HIGH,
                "SQL Injection Detector",
                LocalDateTime.now()
        ));

        Set<String> whitelist = new HashSet<>();
        whitelist.add("192.168.1.1");

        List<Alert> filteredAlerts = new ArrayList<>();
        for (Alert alert : alerts) {
            if (!whitelist.contains(alert.getIp())) {
                filteredAlerts.add(alert);
            }
        }

        assertEquals(0, filteredAlerts.size(), "Une IP whitelistée ne doit pas être retenue");
    }

    // Test 5 : Vérifier que la corrélation augmente bien la sévérité
    private static void testAlertCorrelation() {
        String ip = "198.51.100.10";
        List<Alert> alerts = new ArrayList<>();

        alerts.add(new Alert(
                ip,
                "Brute-force détecté",
                Severity.MEDIUM,
                "Brute-Force Detector",
                LocalDateTime.now()
        ));

        alerts.add(new Alert(
                ip,
                "Scan détecté",
                Severity.MEDIUM,
                "Scan & Vulnerability Detector",
                LocalDateTime.now().plusSeconds(10)
        ));

        AlertCorrelator correlator = new AlertCorrelator();
        List<Alert> correlatedAlerts = correlator.correlate(alerts);

        assertEquals(Severity.HIGH, correlatedAlerts.get(0).getSeverity(),
                "La corrélation de 2 détecteurs doit augmenter la sévérité d'un niveau");
        assertEquals(Severity.HIGH, correlatedAlerts.get(1).getSeverity(),
                "La corrélation de 2 détecteurs doit augmenter la sévérité d'un niveau");
    }
}