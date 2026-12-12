<!-- Isometric artwork, independent of the displayed traffic values. -->
<svg class="relay" viewBox="0 0 540 248" fill="none" aria-hidden="true" focusable="false">
  <defs>
    <linearGradient id="plate" x2="0.85" y2="1">
      <stop stop-color="#FEFFFF"/><stop offset="1" stop-color="#C9D7FF"/>
    </linearGradient>
    <linearGradient id="edge">
      <stop stop-color="#CDDCFF"/><stop offset=".47" stop-color="#92ACFF"/><stop offset=".55" stop-color="#6687ED"/><stop offset="1" stop-color="#B6CCFF"/>
    </linearGradient>
    <linearGradient id="core">
      <stop stop-color="#78DCFF"/><stop offset=".5" stop-color="#3E6DFF"/><stop offset="1" stop-color="#7DE6FF"/>
    </linearGradient>
    <linearGradient id="wire">
      <stop stop-color="#B9DBFF" stop-opacity="0"/><stop offset=".25" stop-color="#B9DBFF"/><stop offset=".64" stop-color="#DAE9FF"/><stop offset="1" stop-color="#B9DBFF" stop-opacity="0"/>
    </linearGradient>
    <pattern id="mesh" width="70" height="36" patternUnits="userSpaceOnUse">
      <path d="M0 0l70 36m0-36L0 36" stroke="#D8E4FF" opacity=".16" stroke-width=".8"/>
      <circle cx="35" cy="18" r="1.6" fill="#D8E4FF" opacity=".38"/>
    </pattern>
    <radialGradient id="haze"><stop stop-color="#AFDBFF" stop-opacity=".5"/><stop offset="1" stop-color="#82ABFF" stop-opacity="0"/></radialGradient>
    <g id="layer">
      <path d="M-86 0v17q0 5 9 10l65 33q12 6 24 0l65-33q9-5 9-10V0" fill="url(#edge)" />
      <path d="M-77-9l65-33q12-6 24 0l65 33q18 9 0 18L12 42q-12 6-24 0L-77 9q-18-9 0-18Z" fill="url(#plate)" stroke="#F7FBFF" stroke-width="1.5"/>
      <path d="M-67 22l21 11" stroke="#3C67DF" stroke-width="3" stroke-linecap="round"/>
      <circle cx="58" cy="27" r="2.5" fill="#ACFFFF"/><circle cx="48" cy="32" r="2.5" fill="#ACFFFF"/>
    </g>
    <g id="hub">
      <ellipse rx="29" ry="15" fill="#97BDFF" fill-opacity=".17" stroke="#C5E3FF" stroke-opacity=".5"/>
      <ellipse rx="17" ry="8.8" fill="#C4DAFF" fill-opacity=".45" stroke="#DAF8FF"/>
      <ellipse rx="8" ry="4.4" fill="#FFF"/>
      <path d="M0 0v-28" stroke="#DCFBFF" stroke-width="1.5" stroke-dasharray="3 3"/>
      <circle cy="-28" r="5" fill="#A8F8FF" stroke="#FFF" stroke-width="1.5"/>
    </g>
  </defs>
  <ellipse cx="305" cy="110" rx="235" ry="164" fill="url(#haze)" />
  <path d="M0 0h540v248H0z" fill="url(#mesh)" />
  <g stroke="url(#wire)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
    <path d="M0 36l105 54h70l140 72 140-72h70l70-36M0 252l175-90h70l70-36 140 72h70l70 36"/>
    <path d="M-35 198l140-72 140 72 210-108h70L700 0M-35 54L70 108h70l70 36 140-72 175 90h70" stroke-dasharray="4 5"/>
    <path d="M35-18l210 108h70l140-72M140 288l105-54h70l140-72h70l70-36"/>
  </g>
  <use href="#hub" x="105" y="90"/><use href="#hub" x="455" y="162"/><use href="#hub" x="175" y="162"/>
  <g transform="translate(305 90)">
    <path d="M-111 52 0-6l111 58L0 110Z" stroke="#DDF3FF" stroke-opacity=".36" stroke-dasharray="4 4"/>
    <path d="M-90 70 0 24l90 46L0 116Z" fill="#082AAB" opacity=".23"/>
    {#each [48, 24, 0] as y}
      <g transform={'translate(0 ' + y + ')'}>
        <path d="M-78 14v9L0 63l78-40v-9" fill="url(#core)"/>
        <use href="#layer"/>
      </g>
    {/each}
    <g transform="matrix(.94 .48 -.94 .48 0 0)">
      <rect x="-26" y="-26" width="52" height="52" rx="14" fill="#4672FF"/>
      <path d="M11-12H-5a7 7 0 0 0 0 14h2 M-11 12H5a7 7 0 0 0 0-14H3" stroke="#FFF" stroke-width="4" stroke-linecap="round"/>
      <circle cx="11" cy="-12" r="3.5" fill="#BCF5FF"/><circle cx="-11" cy="12" r="3.5" fill="#BCF5FF"/>
    </g>
  </g>
</svg>
