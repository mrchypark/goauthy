# Provider artwork

SVG marks come from [PocketBase's provider adapters](https://github.com/pocketbase/pocketbase/tree/7f2773ec234b62d0b80ca47c508397cb3d0da3ea/tools/auth), pinned to commit `7f2773ec234b62d0b80ca47c508397cb3d0da3ea`. PocketBase's source is [MIT licensed](https://github.com/pocketbase/pocketbase/blob/7f2773ec234b62d0b80ca47c508397cb3d0da3ea/LICENSE.md). The full license notice is bundled in `LICENSE-PocketBase.txt` and served with the UI assets. Service marks remain the property of their owners. The VK monogram is used for both VK and VK ID.

The extracted SVGs contain no scripts, event handlers, embedded images, or external resource references. They are served locally through the UI asset handler. Sign-in pages make no third-party requests for artwork. Unknown or custom OIDC authorities use a neutral key icon.

The Naver icon is the unmodified light-theme white tile from the [official Korean PNG bundle](https://developers.naver.com/inc/devcenter/downloads/bi/NAVER_login_KR.zip), following [Naver's button guide](https://developers.naver.com/docs/login/bi/bi.md). CSS keeps the mark at 20px by excluding the supplied tile's outer whitespace from the visible slot.

The row layout follows the existing GoAuthy design tokens. The logo plus action text follows [Google's sign-in guidance](https://developers.google.com/identity/branding-guidelines) and [Clerk's labeled social-button option](https://clerk.com/docs/guides/customizing-clerk/appearance-prop/options). Keep provider names visible, even when a logo is present.
