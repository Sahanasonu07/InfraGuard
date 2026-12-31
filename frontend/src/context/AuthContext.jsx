import { createContext, useContext, useState } from "react";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(
    () => localStorage.getItem("infraguard_token")
  );

  const [user, setUser] = useState(() => {
    const savedUser = localStorage.getItem("infraguard_user");
    return savedUser ? JSON.parse(savedUser) : null;
  });

  const login = (token, user) => {
    localStorage.setItem("infraguard_token", token);
    localStorage.setItem("infraguard_user", JSON.stringify(user));

    setToken(token);
    setUser(user);
  };

  const logout = () => {
    localStorage.removeItem("infraguard_token");
    localStorage.removeItem("infraguard_user");

    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ token, user, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}