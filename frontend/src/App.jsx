import { useState } from 'react'
import UploadZone from './components/UploadZone.jsx'
import ResultCard from './components/ResultCard.jsx'

const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:8000'

export default function App() {
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)

  const analyzeFile = async (file) => {
    setError(null)
    setResult(null)

    if (!file.name.toLowerCase().endsWith('.eml')) {
      setError('Only .eml files are supported.')
      return
    }

    setScanning(true)
    const formData = new FormData()
    formData.append('file', file)

    try {
      const res = await fetch(`${API_BASE}/analyze`, {
        method: 'POST',
        body: formData,
      })

      if (!res.ok) {
        const body = await res.json().catch(() => null)
        throw new Error(body?.detail || `Analysis failed (${res.status})`)
      }

      const data = await res.json()
      setResult(data)
    } catch (err) {
      setError(err.message === 'Failed to fetch'
        ? 'Could not reach the PhishGuard API — is the backend running on ' + API_BASE + '?'
        : err.message)
    } finally {
      setScanning(false)
    }
  }

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <div className="brand-mark">▲</div>
          <div className="brand-text">
            <h1>PHISHGUARD</h1>
            <p>email threat analyzer</p>
          </div>
        </div>
        <div className="status-pill">
          <span className="status-dot" />
          api: {API_BASE.replace(/^https?:\/\//, '')}
        </div>
      </header>

      {!result && (
        <UploadZone onFileSelected={analyzeFile} scanning={scanning} error={error} />
      )}

      {result && (
        <ResultCard result={result} onReset={() => { setResult(null); setError(null) }} />
      )}
    </div>
  )
}
