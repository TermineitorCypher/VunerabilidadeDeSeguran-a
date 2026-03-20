# Cybersecurity Tools Suite 

Uma suite educacional de ferramentas profissionais de cibersegurança desenvolvidas em Java para fins de aprendizado, auditoria e teste de segurança.

## Conteúdo

- [VulnerabilityScanner](#vulnerabilityscanner) - Scanner de portas e detectador de vulnerabilidades
- [PasswordManager](#passwordmanager) - Gerenciador de senhas com encriptação AES-256
- [AttackPatternDetector](#attackpatterndetector) - Análise de logs e detecção de padrões de ataque

---

## VulnerabilityScanner

### Descrição

Ferramenta profissional de scanning de portas que identifica serviços expostos em um host e fornece recomendações de segurança para cada vulnerabilidade detectada.

### Recursos

- Scan de 15 portas comuns (FTP, SSH, HTTP, HTTPS, MySQL, PostgreSQL, MongoDB, Redis, etc.)
- Detecção automática de serviços por porta
- Classificação de risco (CRÍTICO, ALTO, MÉDIO, BAIXO)
- Recomendações de hardening para cada serviço
- Timeout configurável
- Relatório formatado em tempo real

### Como Usar

```bash
# Compilar
javac VulnerabilityScanner.java

# Executar
java VulnerabilityScanner
```

**Menu Interativo:**
```
1. Entre com o host/IP desejado
   - localhost
   - 192.168.1.1
   - example.com

2. Defina o timeout (ms)
   - Padrão: 1000ms

3. Analise os resultados
```

### Exemplo de Saída

```
╔════════════════════════════════════════╗
║   VULNERABILITY SCANNER - Port Scan    ║
╚════════════════════════════════════════╝

Target: localhost
Timeout: 1000ms

Scanning ports...

✓ Port    22 is OPEN (SSH)
✓ Port    80 is OPEN (HTTP)
✓ Port   443 is OPEN (HTTPS)
✓ Port  3306 is OPEN (MySQL)

╔════════════════════════════════════════╗
║            SCAN RESULTS                ║
╚════════════════════════════════════════╝

Total open ports: 4
Scan duration: 1250ms

VULNERABILITIES FOUND:

Port: 22 | Service: SSH
Risk Level: HIGH
Recommendation: Desabilite login root. Use chaves SSH em vez de senhas.
```

###  Portas Monitoradas

| Porta | Serviço | Risco | Recomendação |
|-------|---------|-------|--------------|
| 21 | FTP | CRÍTICO | Use SFTP/SCP |
| 22 | SSH | HIGH | Desabilite root |
| 23 | Telnet | CRÍTICO | Use SSH |
| 25 | SMTP | CRÍTICO | Restrinja acesso |
| 80 | HTTP | MÉDIO | Force HTTPS |
| 443 | HTTPS | LOW | Monitore certificados |
| 3306 | MySQL | HIGH | Altere senhas |
| 5432 | PostgreSQL | HIGH | Use firewall |
| 27017 | MongoDB | HIGH | Configure auth |
| 6379 | Redis | HIGH | Use VPN |

---

## PasswordManager

### Descrição

Gerenciador seguro de senhas com encriptação de nível militar (AES-256). Armazena credenciais de forma criptografada e valida a força de cada senha.

### Recursos de Segurança

- Encriptação AES-256 simétrica
- Chave master persistente
- Validação de força de senha (1-5 pontos)
- Armazenamento em arquivo criptografado
- Gerador automático de senhas fortes
- Detecção de senhas fracas

### Como Usar

```bash
# Compilar
javac PasswordManager.java

# Executar
java PasswordManager
```

**Menu Principal:**

```
1. Add Password       - Adiciona nova credencial
2. Get Password       - Recupera senha criptografada
3. List Services      - Lista todos os serviços
4. Remove Password    - Remove credencial
5. Generate Password  - Gera senha aleatória forte
6. Exit               - Sair
```

### Exemplo de Uso

```
1. Add Password

Service name: Gmail
Username: seu.email@gmail.com
Password: MyP@ssw0rd123!

   Aviso: Senha fraca detectada!
   Score: 3/5
   Detalhes: ['Adicione caracteres especiais']

✓ Credencial adicionada: Gmail
```

### Força de Senha

| Score | Força | Exemplo |
|-------|-------|---------|
| 1* | Muito Fraca | abc123 |
| 2** | Fraca | Abc123 |
| 3***| Média | Abc123! |
| 4**** | Forte | MyAbc123! |
| 5*****| Muito Forte | MyP@ssw0rd123!X |

###  Requisitos de Senha Forte

 Mínimo 8 caracteres   
 Letras maiúsculas (A-Z)  
 Números (0-9)  
 Caracteres especiais (!@#$%^&*)  
 12+ caracteres para máxima segurança

### Arquivos Criados

- `master.key` - Chave de encriptação (Base64)
- `passwords.enc` - Base de dados de senhas encriptadas

---

## AttackPatternDetector

###  Descrição

Ferramenta avançada de análise de logs que detecta automaticamente padrões de ataque, anomalias de segurança e atividades suspeitas em logs do sistema.

###  Recursos de Detecção

-  Detecção de Brute Force (5+ tentativas falhas)
-  Detecção de SQL Injection
-  Detecção de Path Traversal
-  Detecção de User-Agents suspeitos
-  Detecção de DDoS (10+ requisições de um IP)
-  Análise de padrões comportamentais
-  Exportação para CSV

###  Como Usar

```bash
# Compilar
javac AttackPatternDetector.java

# Executar
java AttackPatternDetector
```

**Menu Inicial:**

```
1. Use Sample Logs (Demo)  - Usa logs de exemplo
2. Load From File          - Carrega arquivo de log
```

###  Exemplo de Output

```
╔════════════════════════════════════════════════════════════════╗
║           SECURITY THREAT ANALYSIS REPORT                      ║
╚════════════════════════════════════════════════════════════════╝

SUMMARY:
Total Logs Analyzed: 50
Total Alerts: 12
Suspicious IPs: 4
Failed Login Attempts: 18

ALERTS BY THREAT TYPE:
  FAILED_LOGIN: 8 alerts
  BRUTE_FORCE: 2 alerts
  SQL_INJECTION: 1 alert
  PATH_TRAVERSAL: 1 alert

TOP SUSPICIOUS IPs:
  203.45.67.89 - 5 incidents
  157.23.45.67 - 3 incidents
  210.11.22.33 - 2 incidents
  45.76.89.12 - 1 incident

DETAILED ALERTS:
────────────────────────────────────────────────────────────────────────────────────────────────
 CRITICAL      | BRUTE_FORCE                | Brute force attack detected (5 attempts)  | 203.45.67.89
 CRITICAL      | SQL_INJECTION              | SQL injection detected                    | 157.23.45.67
...
```

### 📋 Tipos de Ataques Detectados

| Tipo | Padrão | Severidade |
|------|--------|-----------|
| **Brute Force** | 5+ failed logins do mesmo IP |  CRÍTICO |
| **SQL Injection** | Comandos SQL em parâmetros |  CRÍTICO |
| **Path Traversal** | Tentativas de `../` e variações |  CRÍTICO |
| **Suspicious UA** | Tools de scanning (sqlmap, nmap) |  ALTO |
| **DDoS** | 10+ requisições de um IP |  ALTO |

###  Formato de Log Aceito

```
2023-01-15 10:30:45 | 192.168.1.100 | admin | Failed login attempt
2023-01-15 10:31:12 | 203.45.67.89 | user | SQL injection detected: SELECT * FROM users
2023-01-15 10:32:00 | 157.23.45.67 | root | Path traversal attempt: ../../etc/passwd
```

###  Exportação de Dados

A ferramenta exporta alertas para CSV com os seguintes campos:
- Type (tipo de ataque)
- Description (descrição)
- IP Address (endereço IP)
- Severity (severidade)
- Timestamp (data/hora)

```bash
# Ao final da análise, escolha exportar para CSV
Export to CSV? (y/n): y
✓ Alertas exportados para: security_alerts.csv
```

---

##  Requisitos do Sistema

- **Java**: JDK 11 ou superior
- **SO**: Windows, Linux, macOS
- **Espaço em disco**: ~1 MB
- **Memória RAM**: 256 MB mínimo

##  Compilação Rápida

```bash
# Compilar todas as ferramentas
javac *.java

# Executar individualmente
java VulnerabilityScanner
java PasswordManager
java AttackPatternDetector
```

##  Casos de Uso

### VulnerabilityScanner
-  Auditoria de segurança de rede
-  Identificação de serviços expostos
-  Teste pré-deploy
-  Análise de conformidade

### PasswordManager
-  Gerenciamento seguro de credenciais
-  Armazenamento de senhas administrativas
-  Compartilhamento seguro em equipes
-  Auditoria de senhas fracas

### AttackPatternDetector
-  Monitoramento de segurança
-  Análise forensic
-  Detecção de intrusões
-  Compliance e auditoria

---

##  Aviso Legal

Estas ferramentas são **exclusivamente para fins educacionais e legítimos**:
-  Auditoria de suas próprias redes
-  Teste de segurança autorizado
-  Fins educacionais e de aprendizado
-  Conformidade e compliance

 **Proibido usar para**:
- Acesso não autorizado
- Roubo de dados
- Ataques a sistemas alheios
- Atividades ilegais

---

##  Melhorias Futuras

- [ ] Suporte a certificados SSL/TLS
- [ ] Integração com SIEM
- [ ] Dashboard web
- [ ] Alertas em tempo real
- [ ] Backup automático de senhas
- [ ] 2FA (Two-Factor Authentication)
- [ ] Hashing com PBKDF2

---

##  Contribuições

Para sugestões, correções ou melhorias, entre em contato ou submeta pull requests.

---

##  Licença

Uso educacional e profissional livre (sem garantias).

---

##  Desenvolvido por

Uma suite educacional de ferramentas de cibersegurança desenvolvidas em Java.

**Última atualização**: Março 2026

---

##  Suporte

Para dúvidas ou problemas:
1. Verifique os requisitos de sistema
2. Consulte os exemplos de uso
3. Valide o formato dos arquivos de entrada
4. Verifique as permissões de arquivo
