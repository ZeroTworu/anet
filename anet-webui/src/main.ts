import { createApp } from 'vue'
import App from './App.vue'
import router from './router'
import 'vuetify/styles'
import './styles/main.css'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import '@mdi/font/css/materialdesignicons.css'
import { createVuetify, type ThemeDefinition } from 'vuetify'

// Общая гамма панели: нейтральный тёмный графит и фирменный оранжевый акцент (#FA6003),
// согласованные с круглым логотипом AN. Семантические статусы (success/online) остаются зелёными.
const dark: ThemeDefinition = {
  dark: true,
  colors: {
    background: '#0E0E0F',
    surface: '#18181A',
    'surface-variant': '#212124',
    'on-surface': '#ECECED',
    'on-background': '#ECECED',
    'on-surface-variant': '#A1A1A6',
    outline: '#343438',
    'outline-variant': '#262629',
    primary: '#FA6003',
    'primary-darken-1': '#D95000',
    'on-primary': '#0B0B0C',
    secondary: '#262629',
    'on-secondary': '#ECECED',
    success: '#2BB894',
    warning: '#D9A441',
    error: '#E5756F',
    info: '#FA6003',
  },
}

const vuetify = createVuetify({
  components,
  directives,
  theme: {
    defaultTheme: 'dark',
    themes: { dark },
  },
  defaults: {
    VTextField: { variant: 'filled' },
    VTextarea: { variant: 'filled' },
    VSelect: { variant: 'filled' },
    VAutocomplete: { variant: 'filled' },
    VCombobox: { variant: 'filled' },
  },
})

createApp(App).use(router).use(vuetify).mount('#app')
