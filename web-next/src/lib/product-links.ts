/** Fixed product configuration. Empty URLs remain visibly unavailable. */
export const PRODUCT_LINKS: {
  tokensAnywhereUrl: string
  desktopDownloadUrl: string
  landingPageUrl: string
  downloadPageUrl: string
  androidDownloadUrl: string
  iosDownloadUrl: string
  webAppHref: string
} = {
  // Tokens Anywhere's site origin, set with NEXT_PUBLIC_TOKENS_ANYWHERE_URL.
  tokensAnywhereUrl: process.env.NEXT_PUBLIC_TOKENS_ANYWHERE_URL ?? '',
  desktopDownloadUrl: '',
  landingPageUrl: '',
  // Download pages ship with no built-in address: the deployment sets them, and
  // an empty value hides the download entry instead of linking to a vendor site.
  downloadPageUrl: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_DOWNLOAD_PAGE_URL ?? '',
  androidDownloadUrl: process.env.NEXT_PUBLIC_AGENTS_ANYWHERE_ANDROID_DOWNLOAD_URL ?? '',
  iosDownloadUrl: '',
  webAppHref: '#/',
}
