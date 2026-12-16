"use client"

// Shown in place of the invite acceptance flow when the deployment has Device Sharing off.
//
// An invite link that arrives at a single-owner deployment must not crash, flash an error, or leave
// a blank page: it explains the situation in one calm sentence and offers the way back.

import { Link2OffIcon } from "lucide-react"

import { useI18n } from "@/components/i18n-provider"
import { Button } from "@/components/ui/button"

export function ShareAcceptDisabledNotice({ onBack }: { onBack: () => void }) {
  const { t } = useI18n()

  return (
    <div
      data-slot="share-accept-disabled"
      className="flex w-full max-w-sm flex-col items-center text-center"
    >
      <div className="flex size-11 items-center justify-center rounded-2xl bg-secondary text-muted-foreground">
        <Link2OffIcon className="size-5" aria-hidden="true" />
      </div>
      <h1 className="mt-4 text-base font-semibold tracking-tight text-foreground">
        {t("sharing.disabledTitle")}
      </h1>
      <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
        {t("sharing.disabledDesc")}
      </p>
      <Button type="button" size="lg" variant="outline" className="mt-6 w-full" onClick={onBack}>
        {t("sharing.acceptBackHome")}
      </Button>
    </div>
  )
}
