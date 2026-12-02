// The default VitePress theme, recoloured to the app's own palette
// (crates/kenter-ui/skins/kenter): see style.css. The landing hero's image
// slot is replaced with a 3D render of the Kenter link (KntrLogo3D.vue); the
// theme's radial halo behind the hero image is kept.
import DefaultTheme from 'vitepress/theme'
import { h } from 'vue'
import KntrLogo3D from './KntrLogo3D.vue'
import './style.css'

export default {
  extends: DefaultTheme,
  Layout() {
    return h(DefaultTheme.Layout, null, {
      'home-hero-image': () => h(KntrLogo3D),
    })
  },
}
