import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import {
  clearAuthStorage,
  fetchMe,
  getAuthProviders,
  getAuthToken,
  loginUser,
  logoutUser,
  refreshSession,
  registerSessionExpiredHandler,
  registerUser,
  requestLoginOtp,
  resendLoginOtp,
  verifyLoginOtp,
  exchangeFirebaseSession,
} from "../services/authApi";
import {
  firebaseRegisterEmail,
  firebaseSendResetEmail,
  firebaseSignInEmail,
  firebaseSignInGoogle,
  firebaseSignOut,
  initFirebaseClient,
  isFirebaseConfigured,
  waitForFirebaseAuthReady,
} from "../services/firebaseClient";

const AuthContext = createContext(null);

export function getHomeRouteForRole(_role) {
  return "/dashboard";
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [providers, setProviders] = useState({
    password_auth: true,
    google_oauth_enabled: false,
  });

  const handleSessionExpired = useCallback(() => {
    clearAuthStorage();
    setUser(null);
    setSessionExpired(true);
  }, []);

  useEffect(() => {
    registerSessionExpiredHandler(handleSessionExpired);
    return () => registerSessionExpiredHandler(null);
  }, [handleSessionExpired]);

  useEffect(() => {
    let active = true;

    async function bootstrapSession() {
      try {
        const providerCfg = await getAuthProviders();
        if (providerCfg?.firebase_config) {
          initFirebaseClient(providerCfg.firebase_config);
        }
        if (active) setProviders(providerCfg);

        const existingToken = getAuthToken();
        if (existingToken) {
          try {
            const me = await fetchMe();
            if (active) setUser(me);
            return;
          } catch {
            // Fall through to Firebase / cookie-based silent refresh
          }
        }

        if (isFirebaseConfigured()) {
          const fbUser = await waitForFirebaseAuthReady();
          if (fbUser) {
            try {
              const fbToken = await fbUser.getIdToken();
              const synced = await exchangeFirebaseSession(fbToken, fbUser.displayName || null, true);
              if (active && synced?.user) {
                setUser(synced.user);
                return;
              }
            } catch {
              // Fall through cleanly
            }
          }
        }

        try {
          const refreshed = await refreshSession();
          if (active && refreshed?.user) {
            setUser(refreshed.user);
          }
        } catch {
          if (active) setUser(null);
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    bootstrapSession();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async ({ email, password, remember_me }) => {
    setSessionExpired(false);
    if (isFirebaseConfigured()) {
      const { idToken } = await firebaseSignInEmail(email, password, remember_me);
      const data = await exchangeFirebaseSession(idToken, null, remember_me);
      setUser(data.user);
      return { otp_required: false, user: data.user };
    }
    const data = await loginUser({ email, password, remember_me });
    if (data?.otp_required) {
      return data;
    }
    setUser(data.user);
    return { otp_required: false, user: data.user };
  }, []);

  const requestOtpLogin = useCallback(async ({ email, remember_me }) => {
    setSessionExpired(false);
    return requestLoginOtp({ email, remember_me });
  }, []);

  const resendOtpLogin = useCallback(async ({ challenge_token }) => {
    setSessionExpired(false);
    return resendLoginOtp({ challenge_token });
  }, []);

  const completeOtpLogin = useCallback(async ({ challenge_token, otp_code, remember_me }) => {
    setSessionExpired(false);
    const data = await verifyLoginOtp({ challenge_token, otp_code, remember_me });
    setUser(data.user);
    return data.user;
  }, []);

  const loginWithGoogle = useCallback(async (remember_me = true) => {
    setSessionExpired(false);
    const { user: fbUser, idToken } = await firebaseSignInGoogle(remember_me);
    const data = await exchangeFirebaseSession(idToken, fbUser.displayName || null, remember_me);
    setUser(data.user);
    return data.user;
  }, []);

  const register = useCallback(async (payload) => {
    if (isFirebaseConfigured()) {
      const fbReg = await firebaseRegisterEmail(
        payload.full_name,
        payload.email,
        payload.password
      );
      return {
        verification_required: true,
        delivery_mode: "firebase",
        message: "Firebase verification email sent. Please open the link in your inbox before signing in.",
        user: {
          email: fbReg.email,
          full_name: fbReg.full_name,
          is_verified: false,
        },
      };
    }
    return registerUser(payload);
  }, []);

  const sendPasswordReset = useCallback(async (email) => {
    if (isFirebaseConfigured()) {
      await firebaseSendResetEmail(email);
      return {
        firebase_handled: true,
        message: `Password reset email sent to ${email}. Check your inbox and spam folder.`,
      };
    }
    return null;
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutUser();
    } finally {
      await firebaseSignOut().catch(() => {});
      setUser(null);
      setSessionExpired(false);
    }
  }, []);

  const refreshUserProfile = useCallback(async () => {
    const me = await fetchMe();
    setUser(me);
    return me;
  }, []);

  const dismissSessionExpired = useCallback(() => {
    setSessionExpired(false);
  }, []);

  const value = useMemo(
    () => ({
      user,
      loading,
      isAuthenticated: Boolean(user),
      sessionExpired,
      providers,
      login,
      loginWithGoogle,
      requestOtpLogin,
      resendOtpLogin,
      completeOtpLogin,
      register,
      sendPasswordReset,
      logout,
      refreshUserProfile,
      dismissSessionExpired,
      getHomeRouteForRole,
      firebaseConfigured: isFirebaseConfigured(),
    }),
    [
      user,
      loading,
      sessionExpired,
      providers,
      login,
      loginWithGoogle,
      requestOtpLogin,
      resendOtpLogin,
      completeOtpLogin,
      register,
      sendPasswordReset,
      logout,
      refreshUserProfile,
      dismissSessionExpired,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return ctx;
}
