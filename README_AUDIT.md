# Аудит захищеності OWASP WebGoat v2025.3 (РГР, Варіант 3: серіалізація та XXE)

- **Виконавець:** Борисов Данііл Євгенович, група ІП-35 (ФІОТ, кафедра ІПІ, КПІ ім. Ігоря Сікорського)
- **Викладач:** Соколовський Владислав Володимирович
- **Цільовий застосунок:** OWASP WebGoat `v2025.3` (upstream `WebGoat/WebGoat`, коміт `c3ed45a733377bc7313b93f57ff518254d81380f`), Java 23 / Spring Boot
- **Профіль аудиту:** серіалізація та XXE

## Історія комітів

1. **Baseline (`63407ec`):** вихідний код OWASP WebGoat `v2025.3`, ізольований стенд `docker-compose.yml` (`internal: true`, `172.29.0.0/24`) та конфігурації сканерів (`configs/`).
2. **Первинні сканування та верифікація (`84a974d`):** звіти Semgrep (офіційні й власні правила), SpotBugs 4.9.3 + FindSecBugs 1.13.0, Trivy v0.76.2 (SCA + CycloneDX 1.7 SBOM), Gitleaks v8.30.1, detect-secrets 1.5.0 (`scans/before/`) та журнали ізоляції й базової перевірки (`evidence/before/`).
3. **Регресійні тести на вразливій базі (`9f15f01`):** 14 захисних тестів JUnit 5 (`src/test/java/org/owasp/webgoat/security/SerializationXxeRegressionTest.java`) із зафіксованим падінням 11/11 тестів безпеки на невиправленому коді (`evidence/tests_before_summary.txt`).
4. **Архітектурні виправлення та повторна верифікація (HEAD):** усунення V-01–V-08, проходження 14/14 регресійних тестів (`evidence/tests_after_summary.txt`), повторний прогін усіх 5 сканерів (`scans/after/`) та перевірка загартованого контейнера (`evidence/after/`).

## Відтворення

```bash
# Збірка та запуск регресійних тестів (потрібен JDK 23)
./mvnw -B -DskipTests package
./mvnw -B test -Dtest=SerializationXxeRegressionTest

# Ізольований стенд (без виходу у зовнішню мережу)
docker compose up -d --build
docker compose ps
docker compose down -v
```
