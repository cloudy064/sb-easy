import { Canvas, Path2D } from 'nsh'

export function Brand() {
  return (
    <Canvas style={{ width: 36, height: 36, borderRadius: 11, backgroundColor: '#0B1118', pointerEvents: 'none' }}
      draw={(c, { width }) => {
        // Route mark, assets/branding/sb-easy-mark-v2.svg (1254 × 1254).
        c.scale(width / 1254, width / 1254)
        c.fillStyle = '#43D7A3'
        c.fill(new Path2D('M856 217H505c-128 0-224 98-224 228s97 236 222 236h14c14 0 26 6 36 17l51 61v-74c0-11 4-20 11-28l45-43-49-49c-9-10-21-16-34-16h-72c-57 0-98-44-98-104 0-58 42-101 98-101h351c39 0 67-27 67-63 0-37-28-64-67-64Z'))
        c.fillStyle = '#55BFEF'
        c.fill(new Path2D('M640 549h128c131 0 218 96 218 231 0 134-87 233-214 233H376c-37 0-64-28-64-65 0-36 27-65 64-65h396c54 0 87-42 87-103 0-63-33-99-91-99h-48c-13 0-24 5-33 16l-48 62v-75c0-11 4-21 12-29l42-41-43-45c-8-8-11-14-10-20Z'))
      }} />
  )
}

// Draw in points so the landscape stays sharp at phone and desktop densities.
// The horizon is decorative. No part of it represents measured network data.
export function Landscape(props: { connected: boolean }) {
  return (
    <Canvas style={{ position: 'absolute', top: 0, bottom: 0, left: 0, right: 0, pointerEvents: 'none' }}
      draw={(c, { width, height }) => {
        if (!width || !height) return
        const online = props.connected
        const scale = Math.min(height / 180, width / 320)
        const w = width / scale
        const h = height / scale
        c.scale(scale, scale)
        c.translate(w, h - 180)
        const sky = c.createLinearGradient(0, 0, 0, 140)
        sky.addColorStop(0, online ? '#103950' : '#162D59')
        sky.addColorStop(0.56, online ? '#1B979F' : '#276FA0')
        sky.addColorStop(0.92, online ? '#8ADFC6' : '#87CCDD')
        sky.addColorStop(1, '#C0F4E4')
        c.fillStyle = sky
        c.fillRect(-w, 180 - h, w, h)

        function dot(x: number, y: number, r: number, color: string) {
          c.fillStyle = color
          c.beginPath()
          c.arc(x, y, r, 0, 2 * Math.PI)
          c.fill()
        }
        function shape(path: string, color: string) {
          c.fillStyle = color
          c.fill(new Path2D(path))
        }
        // Moon, atmospheric glow and a sparse, deterministic star field.
        const moon = -121
        const glow = c.createRadialGradient(moon, 64, 9, moon, 64, 114)
        glow.addColorStop(0, '#C0FFF98C')
        glow.addColorStop(1, '#A3F4FF00')
        c.fillStyle = glow
        c.fillRect(moon - 114, -50, 228, 228)
        for (let i = 1; i <= 46; i++) {
          dot(-((i * 137) % 440), (i * i * 11) % 83, i % 5 === 0 ? 0.95 : 0.55, '#E0F7FF99')
        }
        dot(moon, 64, 25, '#EAFFFA1C')
        dot(moon, 64, 20, '#E1FEFF29')
        dot(moon, 64, 16, '#EDFFFA')

        // Layered ridgelines, lit faces, snow and the far shore.
        shape('M-600 90L-410 75 -388 85 -347 70 -289 102 -206 77 -166 98 -156 95 -130 106 -84 91 -55 100 0 77V146H-600Z', '#539BB4')
        shape('M-560 99L-440 83 -384 92 -344 65 -324 79 -319 76 -275 102 -248 90 -227 102 -187 75 -168 93 -163 91 -116 124 0 94V147H-560Z', '#307793')
        shape('M-187 75L-168 93 -163 91 -116 124 -160 108 -171 97 -170 102Z M-344 65L-324 79 -319 76 -275 102 -319 92Z', '#70BDCA')
        shape('M-175 132L-123 105 -112 94 -103 96 -93 83 -87 81 -71 61 -63 70 -58 72 -43 91 -34 88 0 111V146H-175Z', '#215676')
        shape('M-175 132L-123 105 -112 94 -103 96 -93 83 -87 81 -71 61 -78 82 -73 80 -99 113 -89 110 -95 120Z', online ? '#43B6B3' : '#529FC1')
        shape('M-95 87L-87 81 -71 61 -63 70 -58 72 -49 85 -61 77 -64 79 -71 70 -74 77 -78 76 -85 88 -85 84Z', '#C9F8F1')
        shape('M-238 138L-193 112 -166 116 -147 123 -101 124 -56 103 -45 104 -27 88 -13 84 0 74V146H-238Z', '#174A65')
        shape('M-500 82L-419 94 -370 86 -338 102 -318 98 -281 113 -224 98 -184 120 -129 134 -96 140H-500Z', '#103D5D')
        const lake = c.createLinearGradient(0, 136, 0, 180)
        lake.addColorStop(0, online ? '#61CEBA' : '#60ACC6')
        lake.addColorStop(1, '#125371')
        c.fillStyle = lake
        c.fillRect(-w, 136, w, 44)
        for (let i = 0; i < 18; i++) {
          c.fillStyle = i % 3 ? '#D2FFF97A' : '#0E577985'
          c.fillRect(moon - 17 + (i * 53) % 39, 137 + i * 2.3, 4 + (i * 7) % 16, 0.9)
        }
        shape('M-560 75L-359 102 -285 124 -243 125 -202 139 -150 145 -227 151 -150 175 -102 180H-560Z', '#092F48')
        shape('M0 102L-25 119 -42 123 -74 141 -114 150 -60 153 0 145Z', '#103951')
        shape('M0 129L-50 153 -75 157 -108 173 -143 180H0Z', '#08273D')
        for (let i = 0; i < 22; i++) {
          const x = -4.5 * i
          const y = 132 - x * 0.46
          const size = (1 - i / 27) * (0.5 + (i * 17) % 11 / 12)
          c.save()
          c.translate(x, y)
          c.scale(size, size)
          shape('M0 -34L-4 -21H-2L-6 -12H-3L-8 0H8L3 -12H6L2 -21H4Z', '#08273D')
          c.restore()
        }

        const shade = c.createLinearGradient(-w * 0.62, 0, -w * 0.26, 0)
        shade.addColorStop(0, '#0B243D')
        shade.addColorStop(0.36, '#0B2943CC')
        shade.addColorStop(1, '#0A253F00')
        c.fillStyle = shade
        c.fillRect(-w, 180 - h, w, h)
        c.strokeStyle = online ? '#8DFFD4' : '#CBEEFFBD'
        c.lineWidth = 1.2
        if (!online) c.setLineDash([3, 4])
        // Leave the text column completely free of route lines on phones.
        const points = [[-71, 61]]
        let route = 'M-71 61Q-42 25 0 36'
        if (w >= 398) {
          route += 'M-71 61Q-131 -9 -187 75'
          points.push([-187, 75])
        }
        if (w >= 640) {
          route += 'M-187 75Q-268 39 -337 105'
          points.push([-337, 105])
        }
        c.stroke(new Path2D(route))
        for (const [x, y] of points) {
          dot(x, y, 9, online ? '#76FFD349' : '#B7EFFF49')
          dot(x, y, 4.3, '#FFFFFF')
          dot(x, y, 2.65, online ? '#0DBD91' : '#3186B3')
        }
      }} />
  )
}

// A quieter, cropped globe for the secondary summaries. Fade to solid ink
// well before the left edge so long names can use the entire text column.
export function Globe() {
  return (
    <Canvas style={{ position: 'absolute', top: 0, bottom: 0, right: 0, width: '45%', pointerEvents: 'none' }}
      draw={(c, { width, height }) => {
        if (!width || !height) return
        const radius = Math.min(1.1 * height, 0.67 * width)
        c.save()
        c.translate(width - 0.34 * radius, height * 0.9)
        c.rotate(-0.33)
        const light = c.createLinearGradient(0, -radius, 0, 0)
        light.addColorStop(0, '#258A97')
        light.addColorStop(1, '#0F3853')
        c.fillStyle = light
        c.strokeStyle = '#8BDFE267'
        c.beginPath()
        c.arc(0, 0, radius, 0, 2 * Math.PI)
        c.fill()
        c.stroke()
        for (let i = -4; i <= 4; i++) {
          const offset = i * radius / 5
          const edge = Math.sqrt(radius * radius - offset * offset)
          c.beginPath()
          c.moveTo(-edge, offset)
          c.lineTo(edge, offset)
          c.moveTo(0, -radius)
          c.bezierCurveTo(1.33 * offset, -radius, 1.33 * offset, radius, 0, radius)
          c.stroke()
        }
        c.rotate(-0.2)
        c.strokeStyle = '#6DF1CC'
        c.beginPath()
        c.ellipse(0, 0, radius * 1.45, radius * 0.36, 0, 0, 2 * Math.PI)
        c.stroke()
        c.fillStyle = '#CCFFF2'
        c.beginPath()
        c.arc(-radius * 0.9, -radius * 0.282, 3, 0, 2 * Math.PI)
        c.fill()
        c.restore()
        const fade = c.createLinearGradient(0, 0, width, 0)
        fade.addColorStop(0, '#0B243D')
        fade.addColorStop(0.4, '#0B243DD9')
        fade.addColorStop(1, '#0B243D45')
        c.fillStyle = fade
        c.fillRect(0, 0, width, height)
      }} />
  )
}
