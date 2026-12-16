"use client"

// The "create account" entry under the password sign-in form.
//
// Self-service sign-up is a deployment switch (`registration_open` on `/auth/config`): when it is
// off, the entry is not rendered at all — a single-owner deployment never invites anyone to sign up.
// Bootstrap is excluded because the register form is already the only way in at that point.

import { useI18n } from "@/components/i18n-provider"
import { Button } from "@/components/ui/button"
import { shouldOfferRegistration, type ServerCapabilityFlags } from "@/lib/server-capabilities"

export function RegisterModeSwitch({
  config,
  mode,
  onChange,
}: {
  config: ServerCapabilityFlags | null
  mode: "login" | "register"
  onChange: (mode: "login" | "register") => void
}) {
  const { t } = useI18n()
  if (!shouldOfferRegistration(config)) return null
  return (
    <div className="pt-1 text-center" data-slot="register-mode-switch">
      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={() => onChange(mode === "login" ? "register" : "login")}
      >
        {mode === "login" ? t("signIn.switchToRegister") : t("signIn.switchToLogin")}
      </Button>
    </div>
  )
}
