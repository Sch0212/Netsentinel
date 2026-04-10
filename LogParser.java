import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class LogParser {
    // Regex pour le format Apache Combined Log
    private static final String LOG_REGEX = "^(\\S+) (\\S+) (\\S+) \\[(.*?)\\] \"(.*?)\" (\\d{3}) (\\S+) \"(.*?)\" \"(.*?)\"";
    private static final Pattern PATTERN = Pattern.compile(LOG_REGEX);
    
    // Formateur de date (Locale.ENGLISH est important pour lire "Mar", "Apr"...)
    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);

    // Structures de données demandées
    private List<LogEntry> allEntries = new ArrayList<>();
    private Map<String, List<LogEntry>> indexByIp = new HashMap<>();
    private TreeMap<LocalDateTime, List<LogEntry>> indexByTimestamp = new TreeMap<>();

    public void parseFile(String filePath) {
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = br.readLine()) != null) {
                Matcher matcher = PATTERN.matcher(line);
                if (matcher.find()) {
                    String ip = matcher.group(1);
                    String user = matcher.group(3);
                    String dateStr = matcher.group(4);
                    String requestLine = matcher.group(5);
                    int statusCode = Integer.parseInt(matcher.group(6));
                    
                    // Gestion de la taille (parfois un "-" si pas de taille)
                    String sizeStr = matcher.group(7);
                    int size = sizeStr.equals("-") ? 0 : Integer.parseInt(sizeStr);
                    
                    String userAgent = matcher.group(9);

                    // Conversion de la date
                    ZonedDateTime zdt = ZonedDateTime.parse(dateStr, DATE_FORMAT);
                    LocalDateTime timestamp = zdt.toLocalDateTime();

                    // Séparation de la requête (ex: "GET /index.html HTTP/1.1")
                    String[] requestParts = requestLine.split(" ");
                    String method = requestParts.length > 0 ? requestParts[0] : "";
                    String url = requestParts.length > 1 ? requestParts[1] : requestLine;

                    // Création de l'objet
                    LogEntry entry = new LogEntry(ip, user, timestamp, method, url, statusCode, size, userAgent);
                    
                    // Ajout dans les collections
                    allEntries.add(entry);
                    indexByIp.computeIfAbsent(ip, k -> new ArrayList<>()).add(entry);
                    indexByTimestamp.computeIfAbsent(timestamp, k -> new ArrayList<>()).add(entry);
                }
            }
        } catch (IOException e) {
            System.err.println("Erreur de lecture du fichier : " + e.getMessage());
        }
    }

    public void displayDashboard() {
        System.out.println("====== DASHBOARD NETSENTINEL ======");
        System.out.println("1. Total des requêtes parsées : " + allEntries.size());

        System.out.println("\n2. Top 10 des IPs les plus actives :");
        indexByIp.entrySet().stream()
                .sorted((e1, e2) -> Integer.compare(e2.getValue().size(), e1.getValue().size()))
                .limit(10)
                .forEach(e -> System.out.println(" - " + e.getKey() + " : " + e.getValue().size() + " requêtes"));

        System.out.println("\n3. Distribution des codes HTTP :");
        Map<Integer, Long> statusCounts = allEntries.stream()
                .collect(Collectors.groupingBy(LogEntry::getStatusCode, Collectors.counting()));
        statusCounts.forEach((code, count) -> System.out.println(" - " + code + " : " + count));

        System.out.println("\n4. Top 10 des URLs les plus accédées :");
        allEntries.stream()
                .collect(Collectors.groupingBy(LogEntry::getUrl, Collectors.counting()))
                .entrySet().stream()
                .sorted((e1, e2) -> Long.compare(e2.getValue(), e1.getValue()))
                .limit(10)
                .forEach(e -> System.out.println(" - " + e.getKey() + " : " + e.getValue()));

        System.out.println("\n5. Top 5 des User-Agents :");
        allEntries.stream()
                .collect(Collectors.groupingBy(LogEntry::getUserAgent, Collectors.counting()))
                .entrySet().stream()
                .sorted((e1, e2) -> Long.compare(e2.getValue(), e1.getValue()))
                .limit(5)
                .forEach(e -> System.out.println(" - " + e.getKey() + " : " + e.getValue()));
    }
    
    // Getters pour les structures de données (utiles pour la séance 2)
    public Map<String, List<LogEntry>> getIndexByIp() { return indexByIp; }
    public TreeMap<LocalDateTime, List<LogEntry>> getIndexByTimestamp() { return indexByTimestamp; }
    public List<LogEntry> getAllEntries() { return allEntries; }
}
