import { useRef, useState } from 'react'

export default function UploadZone({ onFileSelected, scanning, error }) {
  const inputRef = useRef(null)
  const [dragging, setDragging] = useState(false)

  const handleFiles = (files) => {
    const file = files?.[0]
    if (!file) return
    onFileSelected(file)
  }

  const handleDrop = (e) => {
    e.preventDefault()
    setDragging(false)
    if (scanning) return
    handleFiles(e.dataTransfer.files)
  }

  return (
    <div
      className={`upload-zone${dragging ? ' dragging' : ''}${scanning ? ' scanning' : ''}`}
      onClick={() => !scanning && inputRef.current?.click()}
      onDragOver={(e) => { e.preventDefault(); if (!scanning) setDragging(true) }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if ((e.key === 'Enter' || e.key === ' ') && !scanning) inputRef.current?.click()
      }}
    >
      <div className="upload-icon">[ .EML ]</div>
      <p className="upload-title">
        {scanning ? 'Scanning message…' : 'Drop a .eml file to analyze'}
      </p>
      <p className="upload-sub">
        {scanning ? 'parsing headers · resolving urls · scoring risk' : 'or click to browse — raw email source only'}
      </p>
      <input
        ref={inputRef}
        type="file"
        accept=".eml"
        className="upload-input"
        onChange={(e) => handleFiles(e.target.files)}
      />
      {error && <div className="upload-error">✕ {error}</div>}
    </div>
  )
}
