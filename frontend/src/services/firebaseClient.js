import { initializeApp, getApps, getApp } from "firebase/app";
import {
  browserLocalPersistence,
  browserSessionPersistence,
  createUserWithEmailAndPassword,
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  reload,
  sendEmailVerification,
  sendPasswordResetEmail,
  setPersistence,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile as firebaseUpdateProfile,
} from "firebase/auth";
import { getFirestore } from "firebase/firestore";

const buildTimeConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY || "",
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || "",
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || "",
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || "",
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || "",
  appId: import.meta.env.VITE_FIREBASE_APP_ID || "",
};

let app = null;
let auth = null;
let db = null;
let googleProvider = null;

function hasValidConfig(cfg) {
  return Boolean(cfg && cfg.apiKey && cfg.authDomain && cfg.projectId && cfg.appId);
}

export function initFirebaseClient(runtimeConfig = null) {
  const cfg = hasValidConfig(runtimeConfig) ? runtimeConfig : buildTimeConfig;
  if (!hasValidConfig(cfg)) return false;

  if (!app) {
    app = getApps().length > 0 ? getApp() : initializeApp(cfg);
    auth = getAuth(app);
    db = getFirestore(app);
    googleProvider = new GoogleAuthProvider();
    googleProvider.setCustomParameters({ prompt: "select_account" });
  }
  return true;
}

// Initialize immediately if Vite build-time env vars were bundled
initFirebaseClient();

export function isFirebaseConfigured() {
  return Boolean(auth);
}

// Backward-compatible constant check evaluated dynamically via getter
export const isFirebaseClientConfigured = hasValidConfig(buildTimeConfig);

export async function firebaseSignInEmail(email, password, rememberMe = false) {
  if (!auth) throw new Error("Firebase Web SDK is not configured.");
  await setPersistence(auth, rememberMe ? browserLocalPersistence : browserSessionPersistence);
  const cred = await signInWithEmailAndPassword(auth, email, password);
  await reload(cred.user);
  if (!cred.user.emailVerified) {
    await sendEmailVerification(cred.user).catch(() => {});
    await signOut(auth);
    throw new Error(
      "Email verification required before signing in. A verification link was sent to your email address."
    );
  }
  const idToken = await cred.user.getIdToken(true);
  return { user: cred.user, idToken };
}

export async function firebaseRegisterEmail(fullName, email, password) {
  if (!auth) throw new Error("Firebase Web SDK is not configured.");
  const cred = await createUserWithEmailAndPassword(auth, email, password);
  if (fullName) {
    await firebaseUpdateProfile(cred.user, { displayName: fullName });
  }
  await sendEmailVerification(cred.user);
  await signOut(auth);
  return {
    email: cred.user.email,
    full_name: fullName,
    verificationSent: true,
  };
}

export async function firebaseSignInGoogle(rememberMe = true) {
  if (!auth || !googleProvider) throw new Error("Firebase Google Sign-In is not configured.");
  await setPersistence(auth, rememberMe ? browserLocalPersistence : browserSessionPersistence);
  const cred = await signInWithPopup(auth, googleProvider);
  const idToken = await cred.user.getIdToken(true);
  return { user: cred.user, idToken };
}

export async function firebaseSendResetEmail(email) {
  if (!auth) throw new Error("Firebase Web SDK is not configured.");
  await sendPasswordResetEmail(auth, email);
}

export async function firebaseSignOut() {
  if (auth) {
    await signOut(auth);
  }
}

export async function getFreshFirebaseToken() {
  if (!auth || !auth.currentUser) return null;
  return auth.currentUser.getIdToken();
}

export function waitForFirebaseAuthReady(timeoutMs = 3000) {
  if (!auth) return Promise.resolve(null);
  if (auth.currentUser) return Promise.resolve(auth.currentUser);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      unsub();
      resolve(auth.currentUser || null);
    }, timeoutMs);
    const unsub = onAuthStateChanged(auth, (fbUser) => {
      clearTimeout(timer);
      unsub();
      resolve(fbUser || null);
    });
  });
}

export { app, auth, db, googleProvider };
