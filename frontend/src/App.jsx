import { useEffect, useState } from 'react'
import AuthScreen from './components/AuthScreen'
import Dashboard from './components/Dashboard'

function storedUser() {
  try { return localStorage.getItem('access_token') ? JSON.parse(localStorage.getItem('current_user')) : null } catch { return null }
}

export default function App() {
  const [user,setUser]=useState(storedUser)
  useEffect(()=>{const expire=()=>{localStorage.clear();setUser(null)};window.addEventListener('auth-expired',expire);return()=>window.removeEventListener('auth-expired',expire)},[])
  return user?<Dashboard user={user} onLogout={()=>setUser(null)}/>:<AuthScreen onAuthenticated={setUser}/>
}
