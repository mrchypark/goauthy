# Provider artwork

`sources.json` is the local runtime manifest. It has one root entry for each
`ProviderPreset.ID`. Each entry provides the exact preset name, local filename,
source URL, pinned source commit when applicable, SHA-256 digest, and license.
The UI serves all artwork locally. It does not make artwork CDN requests.

## Sources and attribution

- Most SVG marks come from Auth.js commit
  [`a1a16a5a7780488c7449feece410033f445d0b31`](https://github.com/nextauthjs/next-auth/tree/a1a16a5a7780488c7449feece410033f445d0b31/docs/public/img/providers).
  Auth.js uses the ISC license. See `LICENSE-AuthJS.txt` for the full text.
- Rauthy, Pocket ID, Casdoor, Forgejo, Gitea, mailcow, and Planning Center use
  selfh.st/icons commit
  [`3d0a4184d02474ade9e2a4ee1748288874f35c3d`](https://github.com/selfhst/icons/tree/3d0a4184d02474ade9e2a4ee1748288874f35c3d).
  It uses CC-BY-4.0. See `LICENSE-selfhst-CC-BY-4.0.txt` for the full text.
  Casdoor has no SVG at this pinned source. Its original-color PNG is used.
- Gitee, Lark, Linear, LiveChat, monday.com, WakaTime, and the neutral OIDC
  icon come from PocketBase commit
  [`7f2773ec234b62d0b80ca47c508397cb3d0da3ea`](https://github.com/pocketbase/pocketbase/tree/7f2773ec234b62d0b80ca47c508397cb3d0da3ea/ui/public/images/oauth2).
  PocketBase uses the MIT license. See `LICENSE-PocketBase.txt` for the full text.
- `google-signin.png` is Google's unmodified official G artwork from
  <https://developers.google.com/static/identity/images/g-logo.png>. The entry
  links to the [Google Identity branding guidelines](https://developers.google.com/identity/branding-guidelines).
- `naver.png` is preserved from Naver's official Korean asset bundle. See the
  [Naver Login brand guide](https://developers.naver.com/docs/login/bi/bi.md).
- Apple uses the Auth.js mark with the same 18px icon and 14px text scale as
  the other provider buttons.
- `vkid.svg` is preserved byte-for-byte from
  <https://unpkg.com/@vkid/sdk@0.0.1-alpha/logo.svg>. The SDK README at commit
  [`8ff76cfe59ea72e370c4c6c3b40712ecfd43aadd`](https://github.com/VKCOM/vkid-web-sdk/blob/8ff76cfe59ea72e370c4c6c3b40712ecfd43aadd/README.md#L3)
  identifies the SDK logo. The package declares ISC. The VK ID mark remains a
  trademark of its owner.

Service marks remain the property of their owners. The manifest digest covers
each local asset. SVG assets contain no scripts, `foreignObject`, embedded
images, or external references. The generic OIDC entry uses a neutral icon.
