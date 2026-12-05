# 외부 로그인 제공자

2026-12-05 기준 관리자 **로그인 제공자** 화면은 서비스 기본 설정 45개를 제공합니다.
서비스 기본 설정은 기존 `google`, `github`, `oidc`, `custom`, `oauth_userinfo`
프로토콜 유형에 적용됩니다. 기본 설정 수는 운영 서버에 등록된 제공자 수와 다릅니다.
목록 화면은 등록 수와 활성 수를 별도로 표시합니다.

관리자 목록에서 위·아래 버튼으로 제공자를 이동한 뒤 **순서 저장**을 누르면
로그인 화면에 반영됩니다. 비활성 제공자도 순서를 보관하며, 새로 등록한 제공자는
저장된 순서 뒤에 추가됩니다. 목록이 변경된 상태에서 저장하면 새로고침을 요청합니다.
환경 변수로 설정한 제공자는 관리자 목록의 정렬 대상에 포함되지 않습니다.

새 기본 설정은 Preview입니다. 로컬 응답 계약과 브라우저 흐름을 검증하지만,
각 서비스의 실제 앱·계정·동의 화면을 모두 검증한 상태는 아닙니다.
앱 등록, API 이용 권한, 콜백 주소와 필요한 동의 항목을 서비스에서 설정해야 합니다.

## 선택 가능한 기본 설정

| 방식 | 서비스 |
| --- | --- |
| 고정 서비스 설정 | Google, GitHub, Kakao, Naver, Discord, Facebook, GitLab, Gitea, Gitee, Bitbucket, Box, Instagram, Lark, LiveChat, Notion, Planning Center, Spotify, Strava, X (Twitter), WakaTime, Yandex, Apple, Twitch, Patreon, Trakt, Linear, monday.com, VK, VK ID |
| 발급자 주소로 OIDC 설정 조회 | Microsoft Entra ID, Auth0, Keycloak, Okta, Authentik, ZITADEL, Amazon Cognito, Generic OpenID Connect, Rauthy, Pocket ID, Casdoor, Duende IdentityServer, Forgejo, Slack, LinkedIn |
| 설치 주소 기반 OAuth 설정 | mailcow |

Linear와 monday.com은 GraphQL POST로 현재 사용자를 조회합니다.
Trakt는 `auth.trakt.tv`에서 PKCE로 인증하며 클라이언트 비밀 값을 보내지 않습니다.
프로필 조회에는 클라이언트 ID와 API 버전 헤더를 전송합니다. Linear도 PKCE를 사용합니다.
VK는 PocketBase와 같은 기존 VK OAuth 앱과 `users.get` API를 지원합니다.
새 VK ID는 별도의 **VK ID** 기본 설정을 선택합니다. 최신 공식 SDK의 `id.vk.ru` 주소를 사용합니다.
VK ID는 클라이언트 ID와 PKCE를 사용하며 비밀 값은 보내지 않습니다. 콜백의 `device_id`는
검증된 브라우저·state·제공자 트랜잭션 안에서만 토큰 요청에 전달합니다. 토큰 응답의 state와
토큰·사용자 조회 응답의 사용자 ID가 일치해야 로그인할 수 있습니다. 반환된 ID 토큰은 신원
근거로 사용하지 않으며, 이메일은 미확인 상태로만 처리합니다.
기존 VK 연결을 VK ID로 자동 전환하거나 같은 숫자 사용자 ID만으로 계정을 연결하지 않습니다.
VK가 토큰 응답에 이메일을 반환하면 미확인 계정 프로필에 사용할 수 있습니다.
mailcow는 설치 서버의 HTTPS 주소를 입력하면 `/oauth/authorize`, `/oauth/token`,
`/oauth/profile`을 자동으로 채웁니다. 경로·쿼리·프래그먼트가 없는 주소를 입력해야 합니다.
mailcow의 비활성 계정과 Linear·monday.com의 비활성 사용자는 로그인할 수 없습니다.

## 설정 순서

1. **관리자 → 로그인 제공자 → 새 로그인 제공자**를 엽니다.
2. **서비스 또는 기본 설정**에서 서비스를 선택합니다.
3. mailcow는 설치 주소를 입력합니다. OIDC 조회 방식이면 정확한 HTTPS 발급자 주소를 입력합니다. **OIDC 설정 불러오기**를 누릅니다.
4. 서비스에 등록한 클라이언트 ID와 비밀 값을 입력합니다.
5. 저장한 뒤 표시되는 콜백 주소를 서비스의 앱 설정에 등록합니다.
6. **활성**을 선택하고 저장합니다. 서버 재시작 없이 로그인 화면에 버튼이 표시됩니다.

Microsoft Entra는 `common` 대신 특정 테넌트의 발급자 주소를 사용합니다.
메타데이터의 issuer가 입력한 주소와 정확히 일치해야 합니다.
메타데이터 조회는 공개 HTTPS 대상으로 제한하며 리디렉션을 따르지 않습니다.

Apple은 미리 생성한 ES256 클라이언트 비밀 JWT를 입력합니다.
최대 4096자를 저장하며, 만료 전에 교체해야 합니다. 개인 키 생성·보관 기능은 없습니다.
Apple의 `form_post` 응답은 등록된 콜백의 GET으로 전환합니다.
전환 단계는 인증을 완료하지 않습니다. 기존 쿠키·state·nonce·서명 검증을 거칩니다.
이름 등 서명되지 않은 `user` 폼 데이터는 계정 정보로 사용하지 않습니다.

## 로그인 버튼

활성화한 제공자는 로고와 “Google 계정으로 계속하기” 같은 동작 문구로 표시합니다.
버튼은 모바일에서도 최소 44px 높이를 유지합니다. 등록된 이름이 길면 줄바꿈합니다.
로고는 앱에 포함되어 있어 외부 이미지 서버에 접속하지 않습니다. 알 수 없는 OIDC 서버는
중립적인 키 아이콘으로 표시하며, 관리자 표시 이름만으로 브랜드를 추측하지 않습니다.

로그인·내 계정·기기 승인·연결 요청의 인증 화면은 같은 버튼 컴포넌트를 사용합니다.
활성 제공자가 5개 이상이면 처음 4개를 표시하고 나머지는 “다른 로그인 방법”에서 펼칩니다.
이 기능은 자바스크립트 없이도 동작합니다.

## 서비스 로그인과 관리 로그인

GoAuthy에 직접 접속하는 `/account/login`은 계정·관리용 로그인입니다.
기본 GoAuthy 로고, 색상과 관리용 안내를 사용하며 제품 테마를 불러오지 않습니다.

제품은 `/account/login`으로 이동시키지 않고 OIDC `/oidc/authorize` 요청을 시작해야 합니다.
검증된 클라이언트의 로그인 화면에만 해당 테마·로고·문구를 적용합니다.
인증 후에는 원래 요청의 등록된 콜백으로 복귀하며, 제품이 토큰을 검증하고
자체 세션을 만든 뒤 원래 제품 화면을 표시합니다.

## 계정 생성과 연결

OIDC는 검증된 ID 토큰의 프로필과 이메일 확인 값을 사용합니다.
OAuth 프로필은 서명된 OIDC 클레임으로 취급하지 않습니다.
이메일이 있는 서비스에서 계정 자동 생성을 허용하면 새 계정을 만들 수 있지만,
이메일은 미확인 상태로 저장합니다. 기존 계정의 동일 이메일과 자동 연결하지 않습니다.
관리자 권한과 MFA 상태도 OAuth 프로필에서 가져오지 않습니다.

이메일을 제공하지 않는 서비스는 기존 계정과 먼저 연결해야 합니다.
이메일 충돌은 생성 거부로 처리하며 기존 계정을 가져오지 않습니다.
새 제공자를 활성화해도 관리자 권한은 부여되지 않습니다.

## 신원 경계

제공자에 연결된 계정이 있으면 유형, 발급자, 클라이언트 ID, 인증·토큰·프로필·JWKS
주소를 변경할 수 없습니다. 변경하려면 새 제공자를 등록하고 다시 연결해야 합니다.
이름, 활성 상태, 범위, 비밀 값 교체는 가능합니다.
제공자 변경과 계정 연결은 같은 저장소 트랜잭션에서 버전을 확인합니다.

서비스별 OAuth 매핑은 발급자와 인증·토큰·프로필 주소가 모두 기본 설정과 같을 때만
적용합니다. 일반 OAuth 응답에서 id 필드를 추측하지 않습니다.
숫자 식별자는 부동소수점으로 바꾸지 않습니다. 중복 JSON 키와 오류 응답은 거부합니다.

새 서비스 연결의 버전에는 `profile-v1/{service}/` 계약 표식을 저장합니다.
기존 일반 OAuth 연결은 계속 sub 필드를 사용합니다. 기본 설정이 추가돼도 기존 연결의
식별자 해석은 바뀌지 않습니다. 매핑 계약을 바꿀 때는 기존 연결에 조용히 적용하지 말고
새 계약과 새 제공자 연결을 사용해야 합니다.

## 검증 범위

- 서비스별 실제 응답 형식을 반영한 식별자·이메일 파싱 테스트
- 토큰 요청 인증 방식, 네이버 토큰 요청의 state, Notion 버전 헤더, Twitch·Trakt 클라이언트 ID 헤더
- Linear·monday.com GraphQL 요청, VK 사용자 조회, mailcow 설치 주소·활성 상태 검증
- VK ID의 PKCE, device_id 전달, 토큰 state·사용자 ID 일치, 콜백 재사용·중복 매개변수 거부
- OIDC 발급자 일치, 리디렉션 거부, 사설 주소 접근 거부
- 연결된 제공자 변경 거부와 버전 보존, 오래된 콜백의 연결 거부
- OAuth 계정 생성의 이메일 미확인 상태와 동일 이메일 자동 연결 거부
- 관리자 생성·수정·활성 전환, 경로 접두사, 모바일 화면에 대한 Chrome 테스트
- Apple의 사이트 간 POST에서 Lax 쿠키 제외와 303 GET에서 쿠키 복원

실제 서비스 계정별 로그인, Safari·Firefox 및 운영 환경 검증은 별도로 필요합니다.
계정 복구를 통한 소유권 변경 시 기존 외부 연결·세션을 유지하지 않는지도 운영 검증에 포함하세요.

## 참고한 원본

- [Rauthy v0.36.2 제공자 API](https://github.com/sebadob/rauthy/blob/v0.36.2/src/api/src/auth_providers.rs): 제공자 설정·조회·활성화 흐름.
- [Rauthy v0.36.2 상위 인증 제공자](https://github.com/sebadob/rauthy/blob/v0.36.2/book/src/auth_providers/index.md): 외부 로그인과 idp_hint.
- [PocketBase 고정 소스 7f2773ec](https://github.com/pocketbase/pocketbase/tree/7f2773ec234b62d0b80ca47c508397cb3d0da3ea/tools/auth): 서비스별 엔드포인트·범위·프로필 형식.
- [네이버 로그인 API](https://developers.naver.com/docs/login/api/api.md): 네이버 토큰 요청과 프로필 경로.
- [Apple의 다른 플랫폼 로그인](https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms): form_post 응답과 앱 등록.
- [Apple 클라이언트 오류 점검](https://developer.apple.com/documentation/technotes/tn3107-resolving-sign-in-with-apple-response-errors): 클라이언트 비밀 JWT 조건.

- [mailcow OAuth 프로필 구현](https://github.com/mailcow/mailcow-dockerized/blob/master/data/web/oauth/profile.php): 프로필 필드와 활성 계정 응답.

- [Trakt PKCE](https://developer.trakt.tv/docs/pkce): 새 인증 주소와 비밀 값 없는 PKCE 요청.
- [Linear OAuth](https://linear.app/developers/oauth-2-0-authentication): PKCE와 토큰 요청.
- [monday.com OAuth 2.1](https://developer.monday.com/apps/docs/oauth-2-1): 최신 토큰 주소와 PKCE.

- [VK ID SDK v2.6.1 고정 소스](https://github.com/VKCOM/vkid-web-sdk/tree/8ff76cfe59ea72e370c4c6c3b40712ecfd43aadd): VK ID 인증·토큰·사용자 조회 요청과 vk.ru 도메인.

- [VK ID Android SDK 토큰 요청](https://github.com/VKCOM/vkid-android-sdk/blob/7a18bdc301fb95b94d7968f49cdaf68d8b884414/sdk/core/network/src/main/kotlin/com/vk/id/network/InternalVKIDRealApi.kt): PKCE 검증 값과 기기 ID를 URL 대신 POST 본문으로 전송.
