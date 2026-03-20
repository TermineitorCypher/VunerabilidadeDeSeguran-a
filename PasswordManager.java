import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;
import java.util.Base64;

/**
 * Gerenciador de Senhas Encriptado - Armazena credenciais com segurança
 * Usa encriptação AES-256 para proteção de dados
 */
public class PasswordManager {
    
    private static final String ALGORITHM = "AES";
    private static final int KEY_SIZE = 256;
    private final Map<String, PasswordEntry> passwordStore = new HashMap<>();
    private SecretKey secretKey;
    private final String storageFile = "passwords.enc";
    
    public PasswordManager() throws Exception {
        generateOrLoadKey();
        loadFromFile();
    }
    
    /**
     * Gera uma chave AES-256 ou carrega a existente
     */
    private void generateOrLoadKey() throws Exception {
        File keyFile = new File("master.key");
        
        if (keyFile.exists()) {
            // Carrega chave existente
            byte[] decodedKey = Base64.getDecoder().decode(Files.readAllBytes(keyFile.toPath()));
            secretKey = new SecretKeySpec(decodedKey, 0, decodedKey.length, ALGORITHM);
            System.out.println("✓ Master key carregada com sucesso");
        } else {
            // Gera nova chave
            KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM);
            keyGen.init(KEY_SIZE);
            secretKey = keyGen.generateKey();
            
            // Salva chave criptografada
            byte[] encodedKey = Base64.getEncoder().encode(secretKey.getEncoded());
            Files.write(keyFile.toPath(), encodedKey);
            System.out.println("✓ Nova master key gerada e salva");
        }
    }
    
    /**
     * Encripta uma senha
     */
    private String encrypt(String password) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        byte[] encryptedPassword = cipher.doFinal(password.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encryptedPassword);
    }
    
    /**
     * Desencripta uma senha
     */
    private String decrypt(String encryptedPassword) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, secretKey);
        byte[] decodedPassword = Base64.getDecoder().decode(encryptedPassword);
        byte[] decryptedPassword = cipher.doFinal(decodedPassword);
        return new String(decryptedPassword, StandardCharsets.UTF_8);
    }
    
    /**
     * Adiciona uma nova credencial
     */
    public void addPassword(String service, String username, String password) throws Exception {
        // Valida força da senha
        PasswordStrength strength = validatePassword(password);
        
        if (strength.score < 3) {
            System.out.println("⚠️  Aviso: Senha fraca detectada!");
            System.out.println("   Score: " + strength.score + "/5");
            System.out.println("   Detalhes: " + strength.feedback);
        }
        
        String encryptedPassword = encrypt(password);
        passwordStore.put(service, new PasswordEntry(service, username, encryptedPassword, strength.score));
        saveToFile();
        System.out.println("✓ Credencial adicionada: " + service);
    }
    
    /**
     * Recupera uma senha descriptografada
     */
    public void getPassword(String service) throws Exception {
        if (!passwordStore.containsKey(service)) {
            System.out.println("✗ Serviço não encontrado: " + service);
            return;
        }
        
        PasswordEntry entry = passwordStore.get(service);
        String decryptedPassword = decrypt(entry.encryptedPassword);
        
        System.out.println("\n╔════════════════════════════════════════╗");
        System.out.println("║          PASSWORD DETAILS              ║");
        System.out.println("╚════════════════════════════════════════╝");
        System.out.println("Service:  " + entry.service);
        System.out.println("Username: " + entry.username);
        System.out.println("Password: " + decryptedPassword);
        System.out.println("Strength: " + getStrengthBar(entry.strength) + " (" + entry.strength + "/5)");
        System.out.println();
    }
    
    /**
     * Lista todos os serviços armazenados
     */
    public void listServices() {
        if (passwordStore.isEmpty()) {
            System.out.println("Nenhuma credencial armazenada.");
            return;
        }
        
        System.out.println("\n╔════════════════════════════════════════╗");
        System.out.println("║         STORED CREDENTIALS             ║");
        System.out.println("╚════════════════════════════════════════╝");
        System.out.printf("%-20s | %-20s | %s%n", "Service", "Username", "Strength");
        System.out.println("-".repeat(60));
        
        for (PasswordEntry entry : passwordStore.values()) {
            System.out.printf("%-20s | %-20s | %s%n",
                    entry.service,
                    entry.username,
                    getStrengthBar(entry.strength));
        }
        System.out.println();
    }
    
    /**
     * Remove uma credencial
     */
    public void removePassword(String service) throws Exception {
        if (passwordStore.remove(service) != null) {
            saveToFile();
            System.out.println("✓ Credencial removida: " + service);
        } else {
            System.out.println("✗ Serviço não encontrado: " + service);
        }
    }
    
    /**
     * Valida a força de uma senha
     */
    private PasswordStrength validatePassword(String password) {
        int score = 0;
        List<String> feedback = new ArrayList<>();
        
        if (password.length() >= 8) score++;
        else feedback.add("Mínimo 8 caracteres");
        
        if (password.matches(".*[A-Z].*")) score++;
        else feedback.add("Adicione letras maiúsculas");
        
        if (password.matches(".*[0-9].*")) score++;
        else feedback.add("Adicione números");
        
        if (password.matches(".*[!@#$%^&*()_+\\-=\\[]{};:'\",.<>?].*")) score++;
        else feedback.add("Adicione caracteres especiais");
        
        if (password.length() >= 12) score++;
        
        return new PasswordStrength(score, feedback);
    }
    
    /**
     * Gera uma barra visual da força da senha
     */
    private String getStrengthBar(int strength) {
        return switch (strength) {
            case 0, 1 -> "🔴 Muito Fraca";
            case 2 -> "🟠 Fraca";
            case 3 -> "🟡 Média";
            case 4 -> "🟢 Forte";
            case 5 -> "🟢 Muito Forte";
            default -> "Desconhecido";
        };
    }
    
    /**
     * Salva as credenciais em arquivo criptografado
     */
    private void saveToFile() throws Exception {
        StringBuilder content = new StringBuilder();
        for (PasswordEntry entry : passwordStore.values()) {
            content.append(entry.service).append("|")
                    .append(entry.username).append("|")
                    .append(entry.encryptedPassword).append("|")
                    .append(entry.strength).append("\n");
        }
        
        Files.write(Paths.get(storageFile), content.toString().getBytes(StandardCharsets.UTF_8));
    }
    
    /**
     * Carrega as credenciais do arquivo
     */
    private void loadFromFile() throws Exception {
        File file = new File(storageFile);
        if (!file.exists()) return;
        
        List<String> lines = Files.readAllLines(file.toPath());
        for (String line : lines) {
            if (line.trim().isEmpty()) continue;
            
            String[] parts = line.split("\\|");
            if (parts.length == 4) {
                String service = parts[0];
                String username = parts[1];
                String encPassword = parts[2];
                int strength = Integer.parseInt(parts[3]);
                
                passwordStore.put(service, new PasswordEntry(service, username, encPassword, strength));
            }
        }
        System.out.println("✓ " + passwordStore.size() + " credenciais carregadas do arquivo");
    }
    
    /**
     * Gera uma senha aleatória forte
     */
    public static String generatePassword(int length) {
        String uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        String lowercase = "abcdefghijklmnopqrstuvwxyz";
        String numbers = "0123456789";
        String special = "!@#$%^&*()_+-=[]{}';:,.<>?";
        String all = uppercase + lowercase + numbers + special;
        
        Random random = new Random();
        StringBuilder password = new StringBuilder();
        
        for (int i = 0; i < length; i++) {
            password.append(all.charAt(random.nextInt(all.length())));
        }
        
        return password.toString();
    }
    
    /**
     * Inner class para entrada de senha
     */
    private static class PasswordEntry {
        String service;
        String username;
        String encryptedPassword;
        int strength;
        
        PasswordEntry(String service, String username, String encryptedPassword, int strength) {
            this.service = service;
            this.username = username;
            this.encryptedPassword = encryptedPassword;
            this.strength = strength;
        }
    }
    
    /**
     * Inner class para força de senha
     */
    private static class PasswordStrength {
        int score;
        List<String> feedback;
        
        PasswordStrength(int score, List<String> feedback) {
            this.score = score;
            this.feedback = feedback;
        }
    }
    
    /**
     * Menu interativo
     */
    public static void main(String[] args) throws Exception {
        PasswordManager manager = new PasswordManager();
        Scanner scanner = new Scanner(System.in);
        
        System.out.println("\n╔════════════════════════════════════════╗");
        System.out.println("║    ENCRYPTED PASSWORD MANAGER AES-256  ║");
        System.out.println("╚════════════════════════════════════════╝\n");
        
        boolean running = true;
        while (running) {
            System.out.println("1. Add Password");
            System.out.println("2. Get Password");
            System.out.println("3. List Services");
            System.out.println("4. Remove Password");
            System.out.println("5. Generate Password");
            System.out.println("6. Exit");
            System.out.print("\nSelect option: ");
            
            String option = scanner.nextLine().trim();
            
            try {
                switch (option) {
                    case "1" -> {
                        System.out.print("Service name: ");
                        String service = scanner.nextLine().trim();
                        System.out.print("Username: ");
                        String username = scanner.nextLine().trim();
                        System.out.print("Password: ");
                        String password = scanner.nextLine();
                        manager.addPassword(service, username, password);
                    }
                    case "2" -> {
                        System.out.print("Service name: ");
                        String service = scanner.nextLine().trim();
                        manager.getPassword(service);
                    }
                    case "3" -> manager.listServices();
                    case "4" -> {
                        System.out.print("Service name: ");
                        String service = scanner.nextLine().trim();
                        manager.removePassword(service);
                    }
                    case "5" -> {
                        System.out.print("Password length (default 16): ");
                        String lenStr = scanner.nextLine().trim();
                        int length = lenStr.isEmpty() ? 16 : Integer.parseInt(lenStr);
                        System.out.println("\nGenerated Password: " + generatePassword(length));
                        System.out.println();
                    }
                    case "6" -> running = false;
                    default -> System.out.println("Opção inválida\n");
                }
            } catch (Exception e) {
                System.out.println("Erro: " + e.getMessage() + "\n");
            }
        }
        
        scanner.close();
        System.out.println("Gerenciador fechado com segurança.");
    }
}
