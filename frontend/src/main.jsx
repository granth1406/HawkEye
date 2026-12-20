import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
// Preview builds set VITE_MOCK_API=true; the module is inert otherwise.
import './lib/mockApi'
import './index.css'

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
