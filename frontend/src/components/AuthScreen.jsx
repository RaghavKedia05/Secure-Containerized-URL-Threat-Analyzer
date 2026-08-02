import { useState } from 'react'
import { Activity, Eye, EyeOff, LockKeyhole, Radar, ShieldCheck } from 'lucide-react'
import { api, errorMessage } from '../api'

export default function AuthScreen({ onAuthenticated }) {
  const [mode, setMode] = useState('login')
  const [form, setForm] = useState({ email: '', password: '' })
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const submit = async (event) => {
    event.preventDefault(); setError(''); setLoading(true)
    try {
      const { data } = await api.post(`/auth/${mode}`, form)
      localStorage.setItem('access_token', data.access_token)
      localStorage.setItem('current_user', JSON.stringify(data.user))
      onAuthenticated(data.user)
    } catch (requestError) { setError(errorMessage(requestError)) } finally { setLoading(false) }
  }

  return <main className="relative flex min-h-screen items-center justify-center overflow-hidden px-5 py-12">
    <div className="absolute left-[10%] top-[15%] h-64 w-64 rounded-full bg-cyan/5 blur-3xl" />
    <div className="relative grid w-full max-w-5xl overflow-hidden rounded-2xl border border-line bg-panel/95 shadow-2xl lg:grid-cols-[1.15fr_.85fr]">
      <section className="hidden min-h-[620px] flex-col justify-between border-r border-line bg-gradient-to-br from-[#0c1c2e] to-ink p-12 lg:flex">
        <div><div className="flex items-center gap-3"><div className="rounded-xl border border-cyan/30 bg-cyan/10 p-2.5"><ShieldCheck className="text-cyan" /></div><div><p className="font-mono text-sm font-semibold tracking-wider text-white">SENTINEL<span className="text-cyan">URL</span></p><p className="label mt-1">Threat intelligence console</p></div></div>
          <h1 className="mt-24 max-w-md text-4xl font-semibold leading-tight text-white">Investigate URL reputation. <span className="text-cyan">Without visiting it.</span></h1>
          <p className="mt-6 max-w-md text-sm leading-7 text-slate-400">A defensive workspace for explainable VirusTotal verdicts, vendor detections, and accountable investigation history.</p>
        </div>
        <div className="grid grid-cols-3 gap-3">{[[Radar,'Reputation only'],[LockKeyhole,'JWT secured'],[Activity,'Audit ready']].map(([Icon,label]) => <div key={label} className="rounded-xl border border-line/70 bg-ink/50 p-4"><Icon size={18} className="mb-3 text-cyan"/><p className="text-xs font-medium text-slate-300">{label}</p></div>)}</div>
      </section>
      <section className="flex min-h-[620px] flex-col justify-center p-7 sm:p-12">
        <div className="mb-10 flex items-center gap-3 lg:hidden"><ShieldCheck className="text-cyan"/><p className="font-mono font-semibold text-white">SENTINEL<span className="text-cyan">URL</span></p></div>
        <p className="label">Secure access</p><h2 className="mt-3 text-2xl font-semibold text-white">{mode === 'login' ? 'Welcome back, analyst' : 'Create analyst account'}</h2><p className="mt-2 text-sm text-slate-500">{mode === 'login' ? 'Authenticate to open the investigation console.' : 'Passwords must contain at least 12 characters.'}</p>
        <form onSubmit={submit} className="mt-8 space-y-5">
          <label className="block"><span className="label mb-2 block">Email address</span><input className="input" type="email" autoComplete="email" required value={form.email} onChange={(e)=>setForm({...form,email:e.target.value})} placeholder="analyst@company.com" /></label>
          <label className="block"><span className="label mb-2 block">Password</span><div className="relative"><input className="input pr-12" type={showPassword?'text':'password'} minLength={mode==='register'?12:1} autoComplete={mode==='login'?'current-password':'new-password'} required value={form.password} onChange={(e)=>setForm({...form,password:e.target.value})} placeholder="••••••••••••"/><button type="button" onClick={()=>setShowPassword(!showPassword)} className="absolute right-4 top-3.5 text-slate-500 hover:text-cyan" aria-label="Toggle password visibility">{showPassword?<EyeOff size={17}/>:<Eye size={17}/>}</button></div></label>
          {error && <p role="alert" className="rounded-lg border border-rose-400/20 bg-rose-400/10 px-4 py-3 text-sm text-rose-300">{error}</p>}
          <button disabled={loading} className="w-full rounded-lg bg-cyan px-4 py-3 text-sm font-bold text-ink transition hover:bg-cyan/90 disabled:cursor-wait disabled:opacity-60">{loading?'Authenticating…':mode==='login'?'Sign in securely':'Create account'}</button>
        </form>
        <p className="mt-7 text-center text-sm text-slate-500">{mode==='login'?'New to SentinelURL?':'Already have access?'} <button onClick={()=>{setMode(mode==='login'?'register':'login');setError('')}} className="font-semibold text-cyan hover:underline">{mode==='login'?'Register':'Sign in'}</button></p>
      </section>
    </div>
  </main>
}
