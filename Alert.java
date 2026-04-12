import java.time.LocalDateTime;

public class Alert {
    private String ip;
    private String description;
    private Severity severity;
    private String detectorName;
    private LocalDateTime timestamp;

    public Alert(String ip, String description, Severity severity, String detectorName, LocalDateTime timestamp) {
        this.ip = ip;
        this.description = description;
        this.severity = severity;
        this.detectorName = detectorName;
        this.timestamp = timestamp;
    }

    public String getIp() { return ip; }
    public String getDescription() { return description; }
    public Severity getSeverity() { return severity; }
    public String getDetectorName() { return detectorName; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public void setSeverity(Severity severity) { this.severity = severity; }

    @Override
    public String toString() {
        return "[" + severity + "] " + detectorName + " (" + ip + ") - " + description;
    }
}