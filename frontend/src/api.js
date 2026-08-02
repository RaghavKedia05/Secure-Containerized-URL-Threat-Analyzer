import axios from 'axios'

export const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || '/api/v1', timeout: 35000 })

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('access_token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) window.dispatchEvent(new Event('auth-expired'))
    return Promise.reject(error)
  },
)

export const errorMessage = (error) => error.response?.data?.detail || (error.code === 'ECONNABORTED' ? 'The request timed out.' : 'Unable to reach the security service.')
