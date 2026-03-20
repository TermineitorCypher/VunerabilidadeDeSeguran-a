import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Detector de Padrões de Ataque - Analisa logs de segurança
 * Identifica atividades suspeitas e padrões de ataque
 */
public class AttackPatternDetector {
    
    private final List<LogEntry> logs = new ArrayList<>();
    private final Map<String, Integer> failedLoginAttempts = new HashMap<>();
    private final Map<String, Integer> suspiciousIPs = new HashMap<>();
    private final List<SecurityAlert> alerts = new ArrayList<>();
    
    // Padrões de regex para diferentes tipos de eventos
    private static final Pattern FAILED_LOGIN = Pattern.compile(
            "(?i)(failed|invalid|denied|unauthorized).*(?:login|authentication|password)"
    );
    
    private static final Pattern BRUTE_FORCE = Pattern.compile(
            "(?i)(multiple|repeated|consecutive).*(?:login|attempt|failed)"
    );
    
    private static final Pattern SQL_INJECTION = Pattern.compile(
            "(?i)(union|select|insert|delete|drop|exec|script|<script|javascript).*(?:where|from|into)"
    );
    
    private static final Pattern PATH_TRAVERSAL = Pattern.compile(
            "(?i)(\\.\\.[\\\\/]|\\$\\{|%2e%2e|\\.\\.%5c|\\.\\.%2f)"
    );
    
    private static final Pattern SUSPICIOUS_USER_AGENT = Pattern.compile(
            "(?i)(sqlmap|nikto|nmap|scanner|bot|crawler|curl|wget|python|java)\\b"
    );
    
    /**
     * Carrega logs de um arquivo
     */
    public void loadLogs(String filePath) throws IOException {
        System.out.println("Carregando logs de: " + filePath);
        
        List<String> lines = Files.readAllLines(Paths.get(filePath));
        for (String line : lines) {
            if (!line.trim().isEmpty()) {
                LogEntry entry = parseLogLine(line);
                if (entry != null) {
                    logs.add(entry);
                }
            }
        }
        
        System.out.println("✓ " + logs.size() + " linhas de log carregadas\n");
    }
    
    /**
     * Gera logs de exemplo para teste
     */
    public void generateSampleLogs() {
        String[] ips = {"192.168.1.100", "203.45.67.89", "157.23.45.67", "210.11.22.33", "45.76.89.12"};
        String[] usernames = {"admin", "user123", "root", "guest", "service"};
        String[] events = {
            "Failed login attempt for user admin",
            "Invalid password provided for user root",
            "SQL injection detected: SELECT * FROM users WHERE id='1' OR '1'='1'",
            "Path traversal attempt: ../../../../../../etc/passwd",
            "Unauthorized access denied",
            "Multiple failed login attempts detected",
            "Suspicious user-agent: sqlmap/1.0",
            "Brute force attack pattern detected"
        };
        
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        LocalDateTime now = LocalDateTime.now();
        
        Random random = new Random();
        for (int i = 0; i < 50; i++) {
            String ip = ips[random.nextInt(ips.length)];
            String user = usernames[random.nextInt(usernames.length)];
            String event = events[random.nextInt(events.length)];
            LocalDateTime timestamp = now.minusHours(random.nextInt(24));
            
            LogEntry entry = new LogEntry(
                    timestamp.format(formatter),
                    ip,
                    user,
                    event,
                    random.nextInt(999)
            );
            logs.add(entry);
        }
        
        System.out.println("✓ " + logs.size() + " logs de exemplo gerados\n");
    }
    
    /**
     * Analisa todos os logs para detectar padrões de ataque
     */
    public void analyzePattern() {
        System.out.println("Analisando padrões de ataque...\n");
        
        for (LogEntry log : logs) {
            detectSuspiciousActivity(log);
        }
        
        detectBruteForce();
        detectDDoSPatterns();
        
        System.out.println("✓ Análise concluída\n");
    }
    
    /**
     * Detecta atividades suspeitas em um log individual
     */
    private void detectSuspiciousActivity(LogEntry log) {
        String eventLower = log.event.toLowerCase();
        
        // Detecta falha de login
        if (FAILED_LOGIN.matcher(log.event).find()) {
            failedLoginAttempts.merge(log.ipAddress, 1, Integer::sum);
            createAlert("FAILED_LOGIN", "Failed login: " + log.username, log.ipAddress, "🔴 CRITICAL");
        }
        
        // Detecta SQL Injection
        if (SQL_INJECTION.matcher(log.event).find()) {
            createAlert("SQL_INJECTION", "SQL injection detected", log.ipAddress, "🔴 CRITICAL");
        }
        
        // Detecta Path Traversal
        if (PATH_TRAVERSAL.matcher(log.event).find()) {
            createAlert("PATH_TRAVERSAL", "Path traversal attempt detected", log.ipAddress, "🔴 CRITICAL");
        }
        
        // Detecta User-Agent suspeito
        if (SUSPICIOUS_USER_AGENT.matcher(log.event).find()) {
            createAlert("SUSPICIOUS_UA", "Suspicious user-agent detected", log.ipAddress, "🟠 HIGH");
        }
        
        // Detecta Brute Force
        if (BRUTE_FORCE.matcher(log.event).find()) {
            suspiciousIPs.merge(log.ipAddress, 1, Integer::sum);
        }
    }
    
    /**
     * Detecta padrão de brute force
     */
    private void detectBruteForce() {
        for (Map.Entry<String, Integer> entry : failedLoginAttempts.entrySet()) {
            if (entry.getValue() >= 5) {
                createAlert("BRUTE_FORCE", "Brute force attack detected (" + entry.getValue() + " attempts)",
                        entry.getKey(), "🔴 CRITICAL");
                suspiciousIPs.merge(entry.getKey(), entry.getValue(), Integer::sum);
            }
        }
    }
    
    /**
     * Detecta padrão de DDoS
     */
    private void detectDDoSPatterns() {
        Map<String, Long> requestsPerIP = logs.stream()
                .collect(Collectors.groupingByConcurrent(LogEntry::getIpAddress, Collectors.counting()));
        
        for (Map.Entry<String, Long> entry : requestsPerIP.entrySet()) {
            if (entry.getValue() > 10) {
                createAlert("DDOS", "Possible DDoS attack from " + entry.getKey() + 
                        " (" + entry.getValue() + " requests)", entry.getKey(), "🟠 HIGH");
            }
        }
    }
    
    /**
     * Cria um alerta de segurança
     */
    private void createAlert(String type, String description, String ip, String severity) {
        SecurityAlert alert = new SecurityAlert(type, description, ip, severity, LocalDateTime.now());
        alerts.add(alert);
    }
    
    /**
     * Exibe relatório de alertas
     */
    public void generateReport() {
        System.out.println("╔════════════════════════════════════════════════════════════════╗");
        System.out.println("║           SECURITY THREAT ANALYSIS REPORT                      ║");
        System.out.println("╚════════════════════════════════════════════════════════════════╝\n");
        
        // Resumo
        System.out.println("SUMMARY:");
        System.out.println("Total Logs Analyzed: " + logs.size());
        System.out.println("Total Alerts: " + alerts.size());
        System.out.println("Suspicious IPs: " + suspiciousIPs.size());
        System.out.println("Failed Login Attempts: " + failedLoginAttempts.values().stream().mapToInt(Integer::intValue).sum());
        System.out.println();
        
        // Alertas por tipo
        System.out.println("ALERTS BY THREAT TYPE:");
        Map<String, List<SecurityAlert>> alertsByType = alerts.stream()
                .collect(Collectors.groupingBy(a -> a.type));
        
        for (Map.Entry<String, List<SecurityAlert>> entry : alertsByType.entrySet()) {
            System.out.println("  " + entry.getKey() + ": " + entry.getValue().size() + " alerts");
        }
        System.out.println();
        
        // IPs suspeitos
        System.out.println("TOP SUSPICIOUS IPs:");
        suspiciousIPs.entrySet().stream()
                .sorted((a, b) -> b.getValue().compareTo(a.getValue()))
                .limit(5)
                .forEach(e -> System.out.printf("  %s - %d incidents%n", e.getKey(), e.getValue()));
        System.out.println();
        
        // Detalhes dos alertas
        System.out.println("DETAILED ALERTS:");
        System.out.println("-".repeat(100));
        
        for (SecurityAlert alert : alerts.stream()
                .sorted(Comparator.comparing((SecurityAlert a) -> a.severity))
                .limit(20)
                .collect(Collectors.toList())) {
            System.out.printf("%s | %-25s | %-40s | %s%n",
                    alert.severity,
                    alert.type,
                    alert.description,
                    alert.ipAddress);
        }
        
        System.out.println("-".repeat(100));
        System.out.println("\n✓ Relatório gerado com sucesso");
    }
    
    /**
     * Exporta alertas para arquivo CSV
     */
    public void exportToCSV(String filename) throws IOException {
        StringBuilder csv = new StringBuilder("Type,Description,IP Address,Severity,Timestamp\n");
        
        for (SecurityAlert alert : alerts) {
            csv.append(alert.type).append(",")
                    .append("\"").append(alert.description).append("\"").append(",")
                    .append(alert.ipAddress).append(",")
                    .append(alert.severity).append(",")
                    .append(alert.timestamp).append("\n");
        }
        
        Files.write(Paths.get(filename), csv.toString().getBytes());
        System.out.println("✓ Alertas exportados para: " + filename);
    }
    
    /**
     * Faz parse de uma linha de log
     */
    private LogEntry parseLogLine(String line) {
        // Exemplo: 2023-01-15 10:30:45 | 192.168.1.100 | admin | Failed login attempt
        String[] parts = line.split("\\|");
        
        if (parts.length >= 4) {
            try {
                return new LogEntry(
                        parts[0].trim(),
                        parts[1].trim(),
                        parts[2].trim(),
                        parts[3].trim(),
                        0
                );
            } catch (Exception e) {
                return null;
            }
        }
        return null;
    }
    
    // Inner classes
    
    private static class LogEntry {
        String timestamp;
        String ipAddress;
        String username;
        String event;
        int statusCode;
        
        LogEntry(String timestamp, String ipAddress, String username, String event, int statusCode) {
            this.timestamp = timestamp;
            this.ipAddress = ipAddress;
            this.username = username;
            this.event = event;
            this.statusCode = statusCode;
        }
        
        public String getIpAddress() {
            return ipAddress;
        }
    }
    
    private static class SecurityAlert {
        String type;
        String description;
        String ipAddress;
        String severity;
        LocalDateTime timestamp;
        
        SecurityAlert(String type, String description, String ipAddress, String severity, LocalDateTime timestamp) {
            this.type = type;
            this.description = description;
            this.ipAddress = ipAddress;
            this.severity = severity;
            this.timestamp = timestamp;
        }
    }
    
    /**
     * Main method
     */
    public static void main(String[] args) throws IOException {
        AttackPatternDetector detector = new AttackPatternDetector();
        
        System.out.println("\n╔════════════════════════════════════════════════════════════════╗");
        System.out.println("║          ATTACK PATTERN DETECTOR - Log Analyzer                 ║");
        System.out.println("╚════════════════════════════════════════════════════════════════╝\n");
        
        Scanner scanner = new Scanner(System.in);
        
        System.out.println("1. Use Sample Logs (Demo)");
        System.out.println("2. Load From File");
        System.out.print("\nSelect option: ");
        
        String option = scanner.nextLine().trim();
        
        try {
            if (option.equals("1")) {
                detector.generateSampleLogs();
            } else if (option.equals("2")) {
                System.out.print("Enter log file path: ");
                String filePath = scanner.nextLine().trim();
                detector.loadLogs(filePath);
            } else {
                System.out.println("Opção inválida");
                scanner.close();
                return;
            }
            
            detector.analyzePattern();
            detector.generateReport();
            
            System.out.print("\nExport to CSV? (y/n): ");
            if (scanner.nextLine().trim().equalsIgnoreCase("y")) {
                detector.exportToCSV("security_alerts.csv");
            }
            
        } catch (IOException e) {
            System.out.println("Erro ao carregar arquivo: " + e.getMessage());
        }
        
        scanner.close();
    }
}
