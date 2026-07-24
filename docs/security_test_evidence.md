# 보안 테스트 증거 보고서

- 일자: 2026-07-24 (패치 후 재검증)
- 실행: `python -m pytest tests/test_security.py tests/test_evidence_probes.py -v` → **35 passed**
- CSV 체크리스트 파일은 수정하지 않음

## 패치 적용 요약

| ID | 목적 | 변경 위치 |
|----|------|-----------|
| E10 | 약한 SECRET_KEY로 세션 위조 차단 | `config.require_secret_key`, `app.create_app` |
| E13 | 기본 Admin1234 관리자 시드 금지 | `app.seed_admin` |
| E5 | PENDING_REVIEW→ACTIVE 판매자 우회 차단 | `app.edit_product` |
| E15 | REJECTED 신고 재처리 차단 | `moderation.process_report` |
| CVE/E18 | Flask≥3.1.3, Cache-Control private | Flask 3.1.3, `set_security_headers` |
| E19 | CSP unsafe-inline 제거 | headers + `static/app.css`, `app.js`, `chat.js` |
| E14 | 로그인 계정 열거 완화 | `app.login` 동일 fail 메시지 |
| E16 | 비번 변경 시 타 세션 무효화 | `User.token_version`, `auth.load_current_user` |

이전 XFAIL 항목(E5, E10, E13–E16, E18, E19)은 패치 후 모두 PASS.

## 로컬 실행

```bash
cd secure-coding
cp .env.example .env
# SECRET_KEY >=16자, ADMIN_PASSWORD >=10자 (Admin1234 금지)
python app.py
python -m pytest tests/ -v
```

## 웹 근거 (의존성)

- Flask **3.1.3** 설치 확인 → [CVE-2026-27205](https://nvd.nist.gov/vuln/detail/CVE-2026-27205) 패치 버전
- 앱 응답 `Cache-Control: no-store, private` → advisory 조건 완화
