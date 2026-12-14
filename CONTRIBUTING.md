# Contributing to AegisGate

Thank you for your interest in contributing to AegisGate! This document provides guidelines for contributing to the project.

## Code of Conduct

Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.

## Getting Started

### Prerequisites

- Python 3.9+
- Node.js 18+ (for frontend development)
- Docker & Docker Compose (optional, for containerized development)

### Setup

```bash
# Clone the repository
git clone https://github.com/adityaatmakuri/aegisgate.git
cd aegisgate

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt -r requirements-dev.txt

# Copy environment template
cp .env.example .env
# Edit .env with your configuration

# Run database migrations
alembic upgrade head

# Run tests
pytest tests/

# Start the backend
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

### Frontend Development

```bash
cd frontend
npm install
npm run dev  # Starts Vite dev server on port 5173
```

---

## How to Contribute

### Reporting Bugs

1. Check if the issue already exists in GitHub Issues
2. Create a new issue with:
   - Clear title and description
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details (Python version, OS, etc.)
   - Screenshots or logs (if applicable)

### Suggesting Enhancements

1. Open an issue with the "enhancement" label
2. Describe the feature and its benefits
3. Provide use cases and examples
4. Discuss implementation approach

### Submitting Pull Requests

1. **Fork** the repository
2. **Create a branch** from `main`:
   ```bash
   git checkout -b feature/your-feature-name
   ```
3. **Make your changes** following the coding standards below
4. **Run tests**:
   ```bash
   pytest tests/
   ruff check backend/ tests/
   mypy backend/
   ```
5. **Commit** with a descriptive message:
   ```bash
   git commit -m "feat: add amazing feature"
   ```
6. **Push** to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```
7. **Open a Pull Request** against `main`

### Commit Message Convention

We follow conventional commits:

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`, `security`

Examples:
- `feat(backend): add JWT refresh token rotation`
- `fix(frontend): resolve dashboard navigation bug`
- `docs(readme): update quick start instructions`
- `test(security): add SQL injection test cases`

---

## Coding Standards

### Python

- Follow PEP 8
- Use type hints for all function signatures
- Run `ruff check backend/ tests/` before committing
- Run `mypy backend/` for type checking
- Write tests for all new functionality
- Docstrings for all public classes and functions

### TypeScript/React

- Use TypeScript for all new code
- Follow ESLint rules
- Use functional components with hooks
- Properly type all props and state
- Write tests for all new components

### Documentation

- Update README.md for user-facing changes
- Update docs/ for architectural changes
- Add docstrings for all public APIs
- Keep acceptance criteria up to date

---

## Project Structure

```
aegisgate/
├── backend/           # Python/FastAPI backend
│   ├── algorithms/    # Rate limiting algorithms
│   ├── database/      # SQLAlchemy models, session, migrations
│   ├── middleware/    # HTTP middlewares
│   ├── monitoring/    # Logging, metrics, OpenTelemetry
│   ├── policies/      # Rate limiting policies, shadow mode, simulation
│   ├── repositories/  # SQLAlchemy repositories
│   ├── routes/        # FastAPI route handlers
│   ├── schemas/       # Pydantic v2 DTOs
│   ├── security/      # Auth, fingerprinting, threat detection, risk scoring
│   ├── services/      # Business logic services
│   ├── storage/       # Rate limit stores (Redis, memory, resilient)
│   └── tenants/       # Multi-tenant context
├── frontend/          # React/TypeScript SOC dashboard
├── migrations/        # Alembic database migrations
├── monitoring/        # Prometheus, Grafana configs
├── nginx/             # Nginx configuration
├── redis/             # Redis configuration
├── scripts/           # Utility scripts
├── tests/             # Pytest test suite
├── docs/              # Documentation
└── docs/              # Architecture, security, API, acceptance criteria
```

---

## Release Process

1. Create a release branch from `main`
2. Update version in `pyproject.toml`
3. Update `CHANGELOG.md`
4. Create a GitHub Release
5. CI/CD will build and push Docker images
6. Deploy to production via Docker Compose

---

## Questions?

Open an issue or start a discussion on GitHub. We're happy to help!
