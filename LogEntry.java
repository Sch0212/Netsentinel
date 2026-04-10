import java.time.LocalDateTime;

public class LogEntry {
    private String ip;
    private String user;
    private LocalDateTime timestamp;
    private String method;
    private String url;
    private int statusCode;
    private int size;
    private String userAgent;

    public LogEntry(String ip, String user, LocalDateTime timestamp, String method, String url, int statusCode, int size, String userAgent) {
        this.ip = ip;
        this.user = user;
        this.timestamp = timestamp;
        this.method = method;
        this.url = url;
        this.statusCode = statusCode;
        this.size = size;
        this.userAgent = userAgent;
    }

    // Getters
    public String getIp() { return ip; }
    public String getUser() { return user; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public int getStatusCode() { return statusCode; }
    public int getSize() { return size; }
    public String getUserAgent() { return userAgent; }

    @Override
    public String toString() {
        return "LogEntry{" + "ip='" + ip + "', url='" + url + "', status=" + statusCode + '}';
    }
}