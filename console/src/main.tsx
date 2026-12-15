import { render } from 'preact'
import './styles/tokens.css'
import './styles/base.css'
import './styles/app.css'
import { App } from './App'

const root = document.getElementById('root')
if (root) {
  render(<App />, root)
}
