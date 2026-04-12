import java.util.List;
import java.util.Map;

public interface ThreatDetector {
    List<Alert> analyze(Map<String, List<LogEntry>> indexByIp);
    String getName();
}