"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api, getToken, type User } from "./api";

/** Redirects to /login when there is no valid session. */
export function useRequireAuth() {
  const router = useRouter();
  const [user, setUser] = useState<User | null>(null);

  useEffect(() => {
    if (!getToken()) {
      router.replace("/login");
      return;
    }
    api<User>("/api/v1/me")
      .then(setUser)
      .catch(() => router.replace("/login"));
  }, [router]);

  return user;
}
