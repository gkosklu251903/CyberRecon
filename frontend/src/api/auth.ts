import { apiClient } from '@/api/client'
import type { StandardResponse, TokenResponse, UserInfo } from '@/types/api'

export async function login(username: string, password: string): Promise<TokenResponse> {
  const { data } = await apiClient.post<StandardResponse<TokenResponse>>('/auth/login', { username, password })
  return data.data
}

export async function me(): Promise<UserInfo> {
  const { data } = await apiClient.get<StandardResponse<UserInfo>>('/auth/me')
  return data.data
}
