import { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { api, session } from '../services/api';
const AuthContext = createContext(null);
export function AuthProvider({ children }) {
    const [user, setUser] = useState(session.user || null);
    const [busy, setBusy] = useState(false);
    useEffect(() => { let alive = true; api.restore().then(u => { if (alive && u)
        setUser(u); }); return () => { alive = false; }; }, []);
    const login = async (values) => { setBusy(true); try {
        const d = await api.login(values);
        setUser(d.user);
        return d.user;
    }
    finally {
        setBusy(false);
    } };
    const logout = async () => { await api.logout(); setUser(null); };
    const value = useMemo(() => ({ user, role: user?.active_role, busy, login, logout, setUser }), [user, busy]);
    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
export const useAuth = () => useContext(AuthContext);
