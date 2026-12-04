# 비밀번호 게이트웨이

Python 3.11 표준 라이브러리만 사용하는 인증 역방향 프록시입니다. unauthenticated 사용자는 로그인 화면과 `POST /login`만 사용할 수 있고, 인증 없는 다른 경로와 메서드는 upstream에 전달하지 않고 plain-text 404를 반환합니다.

## 로컬 실행

```sh
cp config.example.json config.json
python3.11 gateway.py set-password --config config.json
python3.11 gateway.py serve --config config.json
```

`set-password`는 터미널에서 비밀번호를 두 번 입력받습니다. 설정 파일에는 비밀번호 원문을 저장하지 않고, PBKDF2-HMAC-SHA256 해시, 임의 salt, 세션 서명 키만 기록합니다. POSIX에서는 설정 파일을 owner-only 권한으로 저장합니다. Windows에서는 설정 파일 ACL을 직접 제한해야 합니다.

`config.json`에서 listener와 upstream을 실제 로컬 앱 주소에 맞게 설정하세요. 예제는 gateway를 `127.0.0.1:18000`에 두고 mock 앱을 `127.0.0.1:18001`에서 실행하는 구성입니다. 앱이 같은 port를 사용한다면 배포 옵션 1처럼 서로 다른 network interface 주소로 bind해야 합니다.

환경변수 `PASSWORD_HASH`와 `SESSION_KEY`는 설정 파일의 값을 덮어씁니다. 두 값은 각각 PBKDF2 record와 32바이트 이상 random key의 base64url 값이어야 합니다. 실제 값이나 session key를 로그, 명령 인자, 저장소에 기록하지 마세요.

## 인증 및 전달 동작

- unauthenticated `GET /` 또는 `GET /login`은 한국어 비밀번호 화면을 보여 줍니다. unauthenticated `POST /login`만 비밀번호 확인을 위해 처리합니다.
- 비밀번호가 틀리면 입력란 옆에 오류를 표시합니다. 설정된 실패 횟수를 넘으면 해당 client IP의 로그인을 제한합니다.
- 인증 성공 시 서명되고 만료 시간이 있는 HttpOnly, SameSite=Strict 쿠키를 설정한 뒤 `/`로 redirect합니다. HTTPS listener 또는 `secure_cookie: true`일 때만 Secure를 설정합니다.
- 인증된 요청은 고정된 upstream으로 전달합니다. URL 경로, query, HTTP method, body는 유지합니다. upstream과 origin이 같은 절대 `Location`, `Content-Location`, `Refresh` URL은 gateway 경로로 바꿉니다. `upstream_prefix`가 설정되어 있으면 해당 prefix를 제거합니다. 상대 URL과 다른 origin URL은 그대로 전달합니다. `public_url`을 설정하면 gateway 주소를 포함한 절대 URL을 반환하고, 생략하면 경로만 반환합니다. 응답 `Set-Cookie`의 `Domain`이 upstream host와 같으면 해당 속성을 제거해 브라우저가 gateway host에 쿠키를 저장하게 합니다. 다른 host의 `Domain`과 나머지 앱 쿠키 속성은 유지합니다. HTTP hop-by-hop 헤더는 연결마다 다시 구성하며, 요청에서 gateway session cookie만 제거합니다.
- Server-Sent Events는 chunked response로 중계합니다. WebSocket upgrade는 양방향 tunnel로 전달합니다.
- `GET /__gateway/logout`은 확인 화면이고 `POST /__gateway/logout`은 session을 즉시 폐기하고 쿠키를 지운 뒤 `/`로 redirect합니다. 이 경로는 gateway 전용으로 예약되어 upstream에 전달되지 않습니다.
- `PASSWORD_HASH`, session signature, cookie 값은 gateway access log에 기록하지 않습니다. gateway는 기본적으로 request access log를 남기지 않습니다.

기본 rate limit은 한 client IP에서 300초 동안 비밀번호 오류 5회가 발생하면 300초간 차단합니다. Apache 등의 proxy 뒤에 gateway를 두면 연결 peer가 proxy 주소로 보일 수 있으므로 여러 사용자의 시도가 같은 bucket을 공유할 수 있습니다. 이 구현은 임의의 `X-Forwarded-For`를 신뢰하지 않습니다.

## Listener 설정

`listeners`에 항목을 추가하면 하나의 프로세스가 여러 gateway address와 upstream을 서비스합니다. 각 항목에는 `listen`, `upstream`이 필요하고, TLS를 직접 종료할 때 `tls_cert`와 `tls_key`를 함께 설정합니다.

브라우저가 gateway 주소로 접속하고 upstream 앱이 사설 LAN에서만 접근되는 경우, listener에 `public_url`을 설정하면 앱이 자기 주소로 보낸 절대 redirect가 gateway 주소로 바뀝니다. 아래 IP는 구성 예시이므로 실제 주소로 바꾸세요.

```json
{
  "listen": "0.0.0.0:18000",
  "upstream": "http://192.168.0.44:18001",
  "public_url": "https://111.111.111.11:18000"
}
```

`public_url`은 `http(s)` URL이어야 하며 사용자 정보, query, fragment를 포함할 수 없습니다. 생략하면 같은 upstream origin의 redirect는 `/path?query#fragment` 형태의 상대 gateway 경로로 전달됩니다. `upstream_prefix`가 있으면 URL path에서 해당 prefix를 제거합니다. Upstream이 `Set-Cookie: ...; Domain=192.168.0.44` 또는 `.192.168.0.44`를 반환하면 `Domain` 속성만 제거해 브라우저가 접속한 gateway host에 쿠키가 묶이게 합니다.

```json
{
  "listeners": [
    {
      "listen": "127.0.0.1:18000",
      "upstream": "http://127.0.0.1:18001"
    },
    {
      "listen": "127.0.0.1:18002",
      "upstream": "http://127.0.0.1:18003"
    }
  ],
  "password_hash": "",
  "session_key": ""
}
```

TLS 예시:

```json
{
  "listen": "0.0.0.0:18000",
  "upstream": "http://127.0.0.1:19000",
  "tls_cert": "/etc/letsencrypt/live/example/fullchain.pem",
  "tls_key": "/etc/letsencrypt/live/example/privkey.pem"
}
```

인증서가 Apache에서 종료되고 gateway와 Apache 사이가 HTTP라면 해당 listener에 `"secure_cookie": true`를 설정하세요. `tls_cert`와 `tls_key`는 둘 다 설정하거나 둘 다 생략해야 합니다. HTTPS upstream에는 기본 인증서 검증을 적용합니다.

## 실제 서버 배포 형태

실제 서버는 이 Mac에서 접속할 수 없어 확인하지 않았습니다. 아래 예시는 구조만 설명하며, 앱 bind address, 기존 Apache binding, 방화벽, TLS 인증서 경로는 실제 서버에서 확인한 뒤 설정해야 합니다. listener address와 upstream port가 이미 사용 중이면 gateway는 시작에 실패합니다.

**옵션 1: 앱과 gateway가 서로 다른 interface에서 같은 port를 사용**

각 앱은 loopback에만 bind하고, gateway는 해당 서버의 실제 외부 interface address에 bind합니다. A의 예:

```text
A app:   127.0.0.1:18000
Gateway: <server-interface-ip>:18000
Upstream: http://127.0.0.1:18000
```

B, C, D도 같은 방식으로 각각 18001, 18002, 18003을 사용합니다. `<server-interface-ip>`는 설명용 표기이며 실제 서버의 address로 바꿔야 합니다. 이 구성은 gateway bind address가 앱의 loopback address와 달라야 합니다. `0.0.0.0`으로 gateway를 bind하면 loopback socket과 겹쳐 충돌할 수 있습니다.

**옵션 2: 앱을 내부 port로 옮기고 gateway가 외부 port를 사용**

앱 A-D를 각각 loopback의 19000-19003에 bind하고, gateway를 외부에서 접근할 18000-18003에 bind합니다. app port가 외부에서 접근되지 않도록 host firewall에서도 19000-19003을 차단하세요.

```text
A app:   127.0.0.1:19000  -> Gateway listener: 0.0.0.0:18000
B app:   127.0.0.1:19001  -> Gateway listener: 0.0.0.0:18001
C app:   127.0.0.1:19002  -> Gateway listener: 0.0.0.0:18002
D app:   127.0.0.1:19003  -> Gateway listener: 0.0.0.0:18003
```

이때도 firewall은 app 내부 port를 외부에 열면 안 됩니다. gateway 설정이 alone으로 직접 upstream 접근을 차단하지는 않습니다. Apache가 외부 port를 이미 점유한다면 동일 address/port에 gateway를 함께 bind할 수 없으므로 front-end routing을 별도로 구성해야 합니다.

실제 Apache, 앱, firewall 또는 DNS 설정은 이 프로젝트에서 변경하지 않았습니다. 배포 후에는 실제 서버에서 app port 직접 접근이 차단되는지 별도로 확인해야 합니다.

## 보안 제약

Python 표준 라이브러리 선택은 사용 가능한 Go compiler가 없는 환경을 따른 것입니다. 이 구현은 `http.server.ThreadingHTTPServer`를 사용합니다. [Python 3.11 문서](https://docs.python.org/3.11/library/http.server.html#security-considerations)는 `http.server`가 production용으로 권장되지 않고 기본적인 보안 검사만 제공한다고 명시합니다. 그러므로 local E2E 통과를 production readiness로 해석하지 마세요. 신뢰할 수 있는 private network나 Apache/firewall 뒤에서만 사용하고, real server 검증 전에는 인터넷에 직접 공개하지 마세요.

## 테스트

```sh
python3.11 -m unittest discover -s tests -v
python3.11 scripts/e2e.py
```

E2E는 할당된 비 loopback IPv4 주소가 있으면 해당 주소에 mock application을 bind하고, 없으면 loopback을 사용합니다. 실제 gateway 프로세스와 mock server/thread를 종료하며, `~/.dori/evidence/password-gateway-20261204/e2e/`에 scenario transcript와 mock access log를 저장합니다. 실제 server, DNS, Apache, host firewall 또는 실제 upstream 앱은 테스트하지 않습니다.
