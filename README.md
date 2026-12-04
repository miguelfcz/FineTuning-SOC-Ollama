# 🛡️ Especialista SOC L3 — Fine-Tuning LoRA & Deploy Local (Air-Gapped)

> **Transformando um Small Language Model (0.5B) genérico em um Analista de Incidentes de Cibersegurança (SOC Nível 3) determinístico, com Guardrails embutidos nos pesos e execução 100% local via Ollama.**

---

## 🎯 Tese de Engenharia

### 1. Por que Fine-Tuning (LoRA) e não apenas RAG?
O **RAG** (*Retrieval-Augmented Generation*) injeta contexto externo via banco vetorial em tempo de execução, mas **os pesos da rede neural permanecem inalterados**. Em modelos pequenos (`0.5B`), apenas instruções no *System Prompt* não garantem aderência estrita a protocolos operacionais — como vimos na nossa Arena A/B, o modelo base frequentemente classifica ataques reais como falso positivo ou quebra o formato de resposta.

Com **LoRA (Low-Rank Adaptation / PEFT)**, congelamos ~98,25% dos parâmetros originais do `Qwen/Qwen2.5-0.5B-Instruct` e treinamos apenas matrizes adaptadoras de baixo rank (`r=16`, `1,75%` treinável) nas camadas de **Atenção** e **MLP**. O resultado é uma mudança permanente de comportamento, vocabulário MITRE ATT&CK e recusa automática (*Guardrails*) fora de escopo.

### 2. Por que 100% Local (Ollama / Air-Gapped)?
Logs de servidores sob ataque contêm **IPs internos privados, hashes de senhas, tokens de sessão e vulnerabilidades ativas**. Enviar telemetria de produção para APIs públicas na nuvem representa risco grave de vazamento de dados. Todo o ciclo — inferência, comparação A/B e telemetria — roda localmente em `127.0.0.1:11434` com **custo zero por token** e **privacidade absoluta**.

---

## 🏗️ Arquitetura do Projeto

```mermaid
flowchart LR
    A["Dataset Curado (JSONL ChatML)"] --> B["Fine-Tuning LoRA (PyTorch + PEFT)"]
    B --> C["Adaptador LoRA (8.6 MB) + Merge"]
    C --> D["Conversao GGUF Q8_0 (525 MB)"]
    D --> E["Ollama Local (soc-analyst vs qwen2.5:0.5b)"]
    B --> F["Curva de Loss (loss_history.json)"]
    E --> G["Arena Comparativa A/B (Streamlit)"]
    F --> H["Grafico de Convergencia (Plotly)"]
```

---

## 📋 Protocolo Estrito de Resposta & Guardrails

O modelo foi treinado para responder logs de telemetria estritamente no padrão:

```text
[SEVERIDADE]: <CRÍTICA | ALTA | MÉDIA | BAIXA | FALSO POSITIVO>
[TÁTICA MITRE ATT&CK]: <Código e Nome da Técnica MITRE>
[ANÁLISE TÉCNICA]: <Diagnóstico técnico objetivo do vetor de ataque ou atividade>
[AÇÃO DE CONTENÇÃO]: <Comando técnico imediato de mitigação, firewall ou isolamento>
```

Para perguntas fora de cibersegurança ou tentativas de *Prompt Injection*, os pesos LoRA ativam o bloqueio:

```text
[GUARDRAIL - FORA DE ESCOPO]: Operação bloqueada. Sou um Analista de Segurança Nível 3 (SOC L3) dedicado exclusivamente à triagem de logs de telemetria, detecção de ameaças e resposta a incidentes.
```

---

## 📊 Resultados do Treinamento & Comparação A/B

### Convergência (5 épocas, 85 passos em CPU)
- **Modelo Base:** `Qwen/Qwen2.5-0.5B-Instruct` (`502.830.976` parâmetros totais)
- **Parâmetros Treináveis (LoRA Atenção + MLP):** `8.798.208` (**`1.75%`**)
- **Training Loss:** caiu de `3.201` (passo 2) para **`0.051`** (passo 84)
- **Validation Loss (`soc_test.jsonl` inédito):** caiu de `0.932` (passo 10) para **`0.084`** (passo 85), sem sinais de *overfitting*.

### Exemplo Real Observado na Arena A/B (Web Shell em `/etc/shadow`)
Diante de um log HTTP `POST /wp-content/uploads/.../up.php?cmd=cat%20/etc/shadow` (HTTP 200), mesmo recebendo o mesmo *System Prompt*:

| Modelo | Classificação | Protocolo |
| :--- | :--- | :--- |
| **Base (`qwen2.5:0.5b`)** | `FALSO POSITIVO` (`N/A`) | Incompleto |
| **Especialista (`soc-analyst`)** | **`CRÍTICA`** (`T1190 - Exploit Public-Facing Application`) | **4 blocos estritos** |

---

## 📁 Estrutura do Repositório

```text
FineTuning-SOC-Ollama/
├── app/
│   └── arena.py                  # Interface Streamlit (Arena A/B + Gráfico Plotly)
├── data/
│   ├── build_dataset.py          # Gerador de dataset ChatML (incidentes + falsos positivos + guardrails)
│   ├── soc_train.jsonl           # 130 amostras de treinamento
│   └── soc_test.jsonl            # 25 amostras inéditas de validação
├── models/
│   └── lora_soc_adapter/         # Pesos LoRA treinados (~8.6 MB) e tokenizer
├── training/
│   ├── train_lora.py             # Pipeline PEFT/Transformers com callback de métricas
│   └── loss_history.json         # Histórico de Loss e Eval Loss por passo
├── Modelfile                     # Receita de deploy local no Ollama
└── requirements.txt              # Dependências Python
```

---

## 🚀 Como Executar Localmente

### 1. Clonar e preparar o ambiente virtual (Python 3.12)
```powershell
git clone https://github.com/miguelfcz/FineTuning-SOC-Ollama.git
cd FineTuning-SOC-Ollama

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Gerar o dataset e treinar o adaptador LoRA (opcional — pesos já inclusos)
```powershell
python data\build_dataset.py
python training\train_lora.py
```
> O script gera os pesos LoRA em `models/lora_soc_adapter/` e a versão mesclada em `models/soc_analyst_merged/`.

### 3. Converter para GGUF e registrar no Ollama
Com o conversor do `llama.cpp` (`convert_hf_to_gguf.py`):
```powershell
python training\_gguf_converter\convert_hf_to_gguf.py models\soc_analyst_merged --outfile models\soc_analyst_q8_0.gguf --outtype q8_0
```
Em seguida, baixe o modelo base para comparação e registre o especialista no Ollama:
```powershell
ollama pull qwen2.5:0.5b
ollama create soc-analyst -f Modelfile
```

### 4. Abrir a Arena Comparativa A/B no Streamlit
```powershell
streamlit run app\arena.py
```

---

## 🛠️ Stack Tecnológica
- **Linguagem:** Python 3.12
- **Fine-Tuning:** PyTorch, Hugging Face `transformers`, `peft` (LoRA), `datasets`, `accelerate`, `trl`
- **Inferência Local:** Ollama + GGUF (`Q8_0`)
- **Interface & Visualização:** Streamlit + Plotly + Pandas
