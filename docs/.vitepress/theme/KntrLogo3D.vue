<template>
  <!-- Decorative: the hero name carries the meaning. -->
  <div ref="host" class="kntr-logo-3d" aria-hidden="true"></div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, ref } from 'vue'

const host = ref(null)
let cleanup = () => {}

onMounted(async () => {
  // Client-only: three and WebGL never load during VitePress SSR.
  const THREE = await import('three')
  const { GLTFLoader } = await import('three/addons/loaders/GLTFLoader.js')

  const el = host.value
  if (!el) return

  const size = () => {
    const r = el.getBoundingClientRect()
    return { w: Math.max(1, r.width), h: Math.max(1, r.height) }
  }
  let { w, h } = size()

  const scene = new THREE.Scene() // no lights: the material is self-lit (emissive)
  const camera = new THREE.PerspectiveCamera(35, w / h, 0.1, 100)
  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true })
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2))
  renderer.setSize(w, h)
  renderer.setClearColor(0x000000, 0) // transparent, so the CSS glow haloes the silhouette
  el.appendChild(renderer.domElement)

  const group = new THREE.Group() // the thing we tilt with the mouse
  scene.add(group)

  let mixer = null
  let actions = []
  let span = 0 // length of the longest clip: the shared timeline
  let progress = 0 // 0 = closed, 1 = open
  let target = 0
  let tiltX = 0, tiltY = 0, tTiltX = 0, tTiltY = 0
  const baseY = -Math.PI / 2 // -90° about the up vector: face the link front-on, not side profile

  const url = `${import.meta.env.BASE_URL}kntr-logo.glb`
  new GLTFLoader().load(url, (gltf) => {
    const model = gltf.scene
    model.traverse((o) => {
      if (o.isMesh && o.material) {
        const mats = Array.isArray(o.material) ? o.material : [o.material]
        for (const m of mats) if ('emissiveIntensity' in m) m.emissiveIntensity = 1.5
      }
    })
    group.add(model)

    // Centre and frame (bounds taken at the closed pose; extra camera margin
    // covers the parts moving outward when open).
    const box = new THREE.Box3().setFromObject(model)
    const dim = box.getSize(new THREE.Vector3())
    model.position.sub(box.getCenter(new THREE.Vector3()))
    const maxDim = Math.max(dim.x, dim.y, dim.z) || 1
    const dist = (maxDim / 2) / Math.tan((camera.fov * Math.PI) / 360)
    camera.position.set(0, 0, dist * 1.8)
    camera.lookAt(0, 0, 0)

    // All four per-part clips on one mixer, on one shared timeline: the clips
    // have different lengths (the stud's ends halfway), and each keeps its own
    // timing within the longest. Played once and held at the end, so a clip
    // at its last frame stays there instead of wrapping back to the first.
    mixer = new THREE.AnimationMixer(model)
    actions = gltf.animations.map((clip) => {
      const a = mixer.clipAction(clip)
      a.setLoop(THREE.LoopOnce, 1)
      a.clampWhenFinished = true
      a.play()
      a.paused = true
      return { a, dur: clip.duration }
    })
    span = Math.max(0, ...actions.map((x) => x.dur))
    scrub(0)
  })

  function scrub(p) {
    const t = p * span
    for (const { a, dur } of actions) {
      a.enabled = true
      a.time = Math.min(t, dur)
    }
    if (mixer) mixer.update(0)
  }

  const onEnter = () => { target = 1 }
  const onLeave = () => { target = 0; tTiltX = 0; tTiltY = 0 }
  const onMove = (e) => {
    const r = el.getBoundingClientRect()
    const nx = ((e.clientX - r.left) / r.width) * 2 - 1
    const ny = ((e.clientY - r.top) / r.height) * 2 - 1
    const max = 0.28
    tTiltY = nx * max
    tTiltX = -ny * max
  }
  el.addEventListener('pointerenter', onEnter)
  el.addEventListener('pointerleave', onLeave)
  el.addEventListener('pointermove', onMove)

  const ro = new ResizeObserver(() => {
    const s = size(); w = s.w; h = s.h
    camera.aspect = w / h
    camera.updateProjectionMatrix()
    renderer.setSize(w, h)
  })
  ro.observe(el)

  let raf = 0
  let last = performance.now()
  const tick = (now) => {
    raf = requestAnimationFrame(tick)
    const dt = Math.min(0.05, (now - last) / 1000)
    last = now
    const op = Math.min(1, dt * 4) // open/close easing
    progress += (target - progress) * op
    if (Math.abs(target - progress) < 0.001) progress = target
    scrub(progress)
    const ts = Math.min(1, dt * 8)
    tiltX += (tTiltX - tiltX) * ts
    tiltY += (tTiltY - tiltY) * ts
    group.rotation.x = tiltX
    group.rotation.y = baseY + tiltY
    renderer.render(scene, camera)
  }
  raf = requestAnimationFrame(tick)

  cleanup = () => {
    cancelAnimationFrame(raf)
    ro.disconnect()
    el.removeEventListener('pointerenter', onEnter)
    el.removeEventListener('pointerleave', onLeave)
    el.removeEventListener('pointermove', onMove)
    mixer?.stopAllAction()
    renderer.dispose()
    renderer.domElement.remove()
  }
})

onBeforeUnmount(() => cleanup())
</script>

<style scoped>
.kntr-logo-3d {
  width: 220px;
  height: 220px;
  margin: 0 auto;
  touch-action: none; /* let pointermove drive the tilt without scrolling */
  /* The soft radial halo behind it comes from the theme's
     --vp-home-hero-image-background-image; this is the tight edge-glow the SVG
     had, done with drop-shadow so there's no post-process cost. */
  filter: drop-shadow(0 0 8px rgba(79, 227, 186, 0.55))
    drop-shadow(0 0 22px rgba(79, 227, 186, 0.28));
}
@media (min-width: 960px) {
  .kntr-logo-3d {
    width: 300px;
    height: 300px;
  }
}
.kntr-logo-3d :deep(canvas) {
  display: block;
  width: 100% !important;
  height: 100% !important;
}
</style>
