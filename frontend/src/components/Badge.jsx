const styles = {
  Safe: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300',
  Suspicious: 'border-amber-400/30 bg-amber-400/10 text-amber-300',
  Malicious: 'border-rose-400/30 bg-rose-400/10 text-rose-300',
}

export default function Badge({ value }) {
  return <span className={`inline-flex rounded-full border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider ${styles[value] || 'border-line bg-slate-800 text-slate-400'}`}>{value}</span>
}
