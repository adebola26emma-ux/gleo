const agents = [
  ["Scanner", "Read-only market observation", "STANDBY"],
  ["Risk Checker", "Data quality and risk assessment", "STANDBY"],
  ["Sizer", "Deterministic virtual exposure limits", "STANDBY"],
  ["Executor", "Paper fills and simulated fees only", "STANDBY"],
  ["Logger", "Immutable decision history", "STANDBY"],
  ["Equity Monitor", "Virtual equity and drawdown", "STANDBY"],
];

export default function App() {
  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">G</span><span>GLEO</span></div>
        <p className="eyebrow">SIMULATION TERMINAL</p>
        <nav>
          {["Overview", "Market Intelligence", "Agent Centre", "Risk Analysis", "Simulation", "Portfolio", "Analytics", "Activity Logs", "Settings"].map((item, i) =>
            <a className={i === 0 ? "active" : ""} href="#" key={item}>{item}</a>
          )}
        </nav>
        <div className="sidebar-foot"><span className="dot" /> Simulation environment</div>
      </aside>
      <section className="workspace">
        <header className="topbar">
          <div><p className="eyebrow">WORKSPACE / OVERVIEW</p><h1>Command Centre</h1></div>
          <div className="environment">PAPER MODE <span>●</span></div>
        </header>
        <section className="notice"><strong>Simulation only</strong><span>Market data is read-only. All orders, balances and performance metrics are virtual.</span></section>
        <section className="metrics">
          {[["Portfolio value", "—", "Awaiting configuration"], ["Today's P&L", "—", "No simulation data"], ["Active agents", "0 / 6", "Runtime not started"], ["System status", "Setup", "Infrastructure pending"]].map(([label, value, hint]) =>
            <article className="metric" key={label}><p>{label}</p><strong>{value}</strong><small>{hint}</small></article>
          )}
        </section>
        <section className="section-heading"><div><p className="eyebrow">AUTONOMOUS WORKERS</p><h2>Agent Operations</h2></div><span className="muted">6 registered · 0 running</span></section>
        <section className="agent-grid">
          {agents.map(([name, description, state]) =>
            <article className="agent" key={name}><div className="agent-head"><span className="agent-icon">{name.slice(0, 1)}</span><span className="status">{state}</span></div><h3>{name}</h3><p>{description}</p></article>
          )}
        </section>
        <footer>GLEO <span>Build 0.1.0 · Development foundation</span></footer>
      </section>
    </main>
  );
}
