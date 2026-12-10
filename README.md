# 🛡️ cloud-csv-engine

[![Continuous Security Validation (AWS)](https://github.com/Littlefi-finger47/cloud-csv-engine/actions/workflows/csv-validation.yml/badge.svg)](https://github.com/Littlefi-finger47/cloud-csv-engine/actions/workflows/csv-validation.yml)

Motor de **Continuous Security Validation (CSV)** e **Detection Engineering** para ambientes AWS. O projeto automatiza a emulação de ataques reais com o **Stratus Red Team**, mede o **MTTD (Mean Time to Detect)** nas ferramentas de telemetria da nuvem, identifica *blindspots* e valida regras de **Detection-as-Code** via CI/CD.

---

## 🎯 Problema & Solução

Mesmo com serviços nativos ativados (como o AWS GuardDuty), determinadas técnicas de persistência e abuso de identidade podem passar despercebidas ou demorar para gerar alertas. 

Este repositório demonstra a evolução em duas versões:
* **V1 (`v1.0-baseline`):** Validação utilizando apenas o **AWS GuardDuty**, expondo o *blindspot* na detecção de manipulação de permissões IAM (`T1098`).
* **V2 (`v2.0-detection-as-code`):** Implementação de regra customizada no **Amazon EventBridge** integrada ao **CloudWatch Logs**, eliminando o ponto cego com detecção em menos de 3 segundos.

---

## 📊 Resultados e Cobertura (MITRE ATT&CK)

| Versão | Técnica Emulada | MITRE ATT&CK | Status | Fonte de Detecção | MTTD |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **V1 (Baseline)** | `aws.persistence.iam-backdoor-role` | T1098 | 🔴 BLINDSPOT | GuardDuty (Nativo) | >120s |
| **V2 (Remediada)** | `aws.persistence.iam-backdoor-role` | T1098 | 🟢 DETECTADO | EventBridge (Custom) | **2.93s** |

### Mapa de Cobertura (ATT&CK Navigator)
![Cobertura MITRE ATT&CK](docs/mitre_coverage.svg)

---

## 🛠️ Stack Utilizada

* **Linguagem & CLI:** Python 3.11+, Typer, Rich
* **Cloud & SDK:** AWS (IAM, GuardDuty, EventBridge, CloudWatch Logs), Boto3, AWS CLI
* **Emulação de Ameaças:** Stratus Red Team
* **Mapeamento:** MITRE ATT&CK Navigator (JSON Layer & SVG)
* **Automação (CI/CD):** GitHub Actions (execução agendada semanalmente e sob demanda)

---

## 🚀 Como Executar Localmente

### Pré-requisitos
* Python 3.11+ e ambiente virtual (`.venv`)
* AWS CLI configurado (`aws configure`)
* Stratus Red Team instalado no PATH

### 1. Instalar dependências
```powershell
pip install -r requirements.txt