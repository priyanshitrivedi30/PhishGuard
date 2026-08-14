const RISK_COLOR = {
  red: 'var(--risk-high)',
  orange: 'var(--risk-med)',
  green: 'var(--risk-low)',
}

const RISK_CLASS = { red: 'high', orange: 'med', green: 'low' }
const ENTITY_RISK_CLASS = { HIGH: 'high', MEDIUM: 'medium', LOW: 'low' }

const ARC_LENGTH = Math.PI * 60 // semicircle circumference, r=60

function Gauge({ score, color }) {
  const offset = ARC_LENGTH * (1 - Math.min(score, 100) / 100)
  return (
    <div className="gauge-wrap">
      <svg viewBox="0 0 148 84" width="148" height="84">
        <path
          d="M 14 78 A 60 60 0 0 1 134 78"
          fill="none"
          stroke="var(--border)"
          strokeWidth="10"
          strokeLinecap="round"
        />
        <path
          d="M 14 78 A 60 60 0 0 1 134 78"
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={ARC_LENGTH}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.7s ease' }}
        />
      </svg>
      <div className="gauge-label">
        <div className="gauge-score" style={{ color }}>{score}</div>
        <div className="gauge-max">/ 100</div>
      </div>
    </div>
  )
}

function Section({ title, children }) {
  return (
    <div className="panel">
      <p className="panel-title">{title}</p>
      {children}
    </div>
  )
}

const AUTH_CLASS = { PASS: 'low', FAIL: 'high', NOT_ANALYZED: 'neutral' }

function AuthBadge({ label, value }) {
  const cls = AUTH_CLASS[value] || 'neutral'
  return (
    <div className="auth-badge">
      <span className="auth-label">{label}</span>
      <span className={`auth-value ${cls}`}>{value === 'NOT_ANALYZED' ? 'N/A' : value}</span>
    </div>
  )
}

export default function ResultCard({ result, onReset }) {
  const { filename, headers, attachments, urls, score: scoreData, authentication } = result
  const color = RISK_COLOR[scoreData.color] || 'var(--text-dim)'
  const badgeClass = RISK_CLASS[scoreData.color] || 'low'

  return (
    <div className="results">
      <div className="panel verdict-panel">
        <Gauge score={scoreData.score} color={color} />
        <div className="verdict-info">
          <span className={`verdict-badge ${badgeClass}`}>{scoreData.verdict}</span>
          <div className="verdict-filename">{filename}</div>
        </div>
      </div>

      {scoreData.categories?.length > 0 && (
        <Section title="Risk breakdown">
          <div className="category-bars">
            {scoreData.categories.map((c) => (
              <div className="category-row" key={c.key}>
                <div className="category-label">{c.label}</div>
                <div className="category-track">
                  <div
                    className={`category-fill ${RISK_CLASS[
                      c.band === 'HIGH' ? 'red' : c.band === 'MEDIUM' ? 'orange' : 'green'
                    ]}`}
                    style={{ width: `${c.score}%` }}
                  />
                </div>
                <div className={`category-band ${RISK_CLASS[
                  c.band === 'HIGH' ? 'red' : c.band === 'MEDIUM' ? 'orange' : 'green'
                ]}`}>{c.band}</div>
              </div>
            ))}
          </div>
        </Section>
      )}

      {scoreData.reasons?.length > 0 && (
        <Section title="Risk factors">
          <ul className="reasons-list">
            {scoreData.reasons.map((r, i) => <li key={i}>{r}</li>)}
          </ul>
        </Section>
      )}

      <Section title="Header intelligence">
        <div className="kv-table">
          <div className="kv-key">From</div>
          <div className="kv-val">{headers.from || '—'}</div>
          <div className="kv-key">Reply-To</div>
          <div className="kv-val">{headers.reply_to || '—'}</div>
          <div className="kv-key">To</div>
          <div className="kv-val">{headers.to || '—'}</div>
          <div className="kv-key">Subject</div>
          <div className="kv-val">{headers.subject || '—'}</div>
          <div className="kv-key">Date</div>
          <div className="kv-val">{headers.date || '—'}</div>
          <div className="kv-key">Message-ID</div>
          <div className="kv-val">{headers.message_id || '(none)'}</div>
        </div>
      </Section>

      <Section title="Email authentication">
        {authentication?.present ? (
          <div className="auth-badges">
            <AuthBadge label="SPF" value={authentication.spf} />
            <AuthBadge label="DKIM" value={authentication.dkim} />
            <AuthBadge label="DMARC" value={authentication.dmarc} />
          </div>
        ) : (
          <p className="empty-note">No Authentication-Results header found on this message — SPF/DKIM/DMARC could not be evaluated.</p>
        )}
      </Section>

      <Section title={`URL analysis (${urls?.length || 0})`}>
        {urls?.length ? (
          <div className="entity-list">
            {urls.map((u, i) => (
              <div className="entity-row" key={i}>
                <div className="entity-main">
                  <div className="entity-url">{u.url}</div>
                  {u.flags?.length > 0 && (
                    <div className="entity-flags">
                      {u.flags.map((f, j) => <span className="flag-chip" key={j}>{f}</span>)}
                    </div>
                  )}
                </div>
                <span className={`risk-tag ${ENTITY_RISK_CLASS[u.risk] || 'low'}`}>{u.risk}</span>
              </div>
            ))}
          </div>
        ) : (
          <p className="empty-note">No URLs found in message body.</p>
        )}
      </Section>

      <Section title={`Attachments (${attachments?.length || 0})`}>
        {attachments?.length ? (
          <div className="entity-list">
            {attachments.map((a, i) => (
              <div className="entity-row" key={i}>
                <div className="entity-main">
                  <div className="entity-url">{a.filename || '(unnamed)'}</div>
                  <div className="entity-flags">
                    <span className="flag-chip">{a.content_type}</span>
                    <span className="flag-chip">{a.size} bytes</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="empty-note">No attachments detected.</p>
        )}
      </Section>

      <button className="new-scan-btn" onClick={onReset}>← analyze another message</button>
    </div>
  )
}
