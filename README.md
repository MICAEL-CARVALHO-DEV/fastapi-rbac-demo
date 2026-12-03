# FastAPI RBAC & Multi-Tenant Security Demo

API RESTful em **FastAPI** demonstrando autenticação, autorização granular e isolamento multi-tenant seguindo a metodologia **DevSec Blueprint**:

- **OAuth2 + JWT (`PyJWT`)** com tokens assinados e validação estrita de assinatura
- **RBAC (Role-Based Access Control)** via dependências reutilizáveis (`require_roles`)
- **Prevenção contra IDOR / BOLA** (consultas filtradas obrigatoriamente pelo `tenant_id` autenticado)
- **Hash de senhas com `bcrypt`**
- **Testes automatizados (`pytest` + `TestClient`)** cobrindo login, 403 Forbidden, isolamento entre tenants e rejeição de JWT adulterado
- **CI/CD com GitHub Actions**

## Estrutura do Projeto

```text
fastapi-rbac-demo/
├─ .github/workflows/ci.yml  # Pipeline CI (pytest automático)
├─ tests/test_rbac.py        # Suíte de testes de segurança e RBAC
├─ app.py                    # Aplicação FastAPI, modelos SQLAlchemy e endpoints
├─ seed.py                   # Seed inicial (admin, manager_t2, user e relatórios)
├─ requirements.txt          # Dependências Python
└─ README.md
```

## Fluxo de Segurança

```mermaid
flowchart TD
    A[Client Request] --> B[OAuth2PasswordBearer]
    B --> C[Decode & Verify JWT]
    C -->|Invalid / Tampered| D[401 Unauthorized]
    C -->|Valid| E[require_roles RBAC]
    E -->|Role Denied| F[403 Forbidden]
    E -->|Allowed| G[DB Query Filtered by tenant_id]
    G -->|Cross-tenant IDOR| H[404 Not Found]
    G -->|Owned Resource| I[200 OK]
```

## Como Rodar Localmente

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
python seed.py
uvicorn app:app --reload --port 8000
```

Documentação interativa Swagger/OpenAPI: `http://127.0.0.1:8000/docs`

## Executar Testes

```bash
pytest -v
```
