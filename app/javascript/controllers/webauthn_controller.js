import { Controller } from "@hotwired/stimulus";

// An answer from Clinch other than yes, whose message is meant for the user.
class ServerError extends Error {}

export default class extends Controller {
  static targets = ["nickname", "submitButton", "authenticateButton", "status", "error"];
  static values = {
    challengeUrl: String,
    createUrl: String,
    checkUrl: String
  };

  connect() {
    // Check if WebAuthn is supported
    if (!this.isWebAuthnSupported()) {
      console.warn("WebAuthn is not supported in this browser");
      return;
    }

    // An address already filled in, by a login_hint say, may never change or
    // lose focus, so ask about it now.
    const email = this.element.querySelector('input[type="email"]')?.value;
    if (this.hasCheckUrlValue && email) this.checkEmail(email);
  }

  // Check if browser supports WebAuthn
  isWebAuthnSupported() {
    return (
      window.PublicKeyCredential !== undefined &&
      typeof window.PublicKeyCredential === "function"
    );
  }

  // Check if user has passkeys (for login page)
  checkWebAuthnSupport(event) {
    return this.checkEmail(event.target.value);
  }

  async checkEmail(value) {
    const email = value.trim();

    // Leaving the field and changing it both ask, and asking is rate limited
    if (!email || !this.isValidEmail(email) || email === this.checkedEmail) {
      return;
    }
    this.checkedEmail = email;

    try {
      const response = await fetch(`${this.checkUrlValue}?email=${encodeURIComponent(email)}`);
      if (!response.ok) throw new Error(`Passkey check answered ${response.status}`);
      const data = await response.json();

      // The address has changed since; its own answer is on the way
      if (email !== this.checkedEmail) return;

      // Tell the login form to offer the passkey, or to stop offering it.
      //
      // Don't auto-trigger navigator.credentials.get() — Safari's WebAuthn
      // dialog can become undismissable when invoked without a user gesture.
      // Always let the user click "Continue with Passkey" instead.
      this.dispatch("webauthn-available", {
        detail: {
          hasWebauthn: data.has_webauthn,
          requiresWebauthn: data.requires_webauthn
        }
      });
    } catch (error) {
      if (email === this.checkedEmail) this.checkedEmail = null;
      console.error("Error checking WebAuthn support:", error);
    }
  }

  // Start registration ceremony
  async register(event) {
    event.preventDefault();

    if (!this.isWebAuthnSupported()) {
      this.showError("WebAuthn is not supported in your browser");
      return;
    }

    const nickname = this.nicknameTarget.value.trim();
    if (!nickname) {
      this.showError("Please enter a nickname for this passkey");
      return;
    }

    this.setLoading(true);
    this.clearMessages();

    try {
      // Get registration challenge from server
      const credentialCreationOptions = await this.postJSON(this.challengeUrlValue);
      if (this.sentElsewhere(credentialCreationOptions)) return;

      // Use modern Web Authentication API Level 3 to parse options
      // This automatically handles all base64url encoding/decoding
      const publicKeyOptions = PublicKeyCredential.parseCreationOptionsFromJSON(
        credentialCreationOptions
      );

      // Create credential via WebAuthn API
      const credential = await navigator.credentials.create({
        publicKey: publicKeyOptions
      });

      if (!credential) {
        throw new Error("Failed to create credential");
      }

      // Send credential to server for verification
      // Use toJSON() to properly serialize the credential
      const result = await this.postJSON(this.createUrlValue, {
        credential: credential.toJSON(),
        nickname: nickname
      });
      if (this.sentElsewhere(result)) return;

      if (result.success) {
        this.showSuccess(result.message);

        // Clear the form
        this.nicknameTarget.value = "";

        // Dispatch event to refresh the passkey list
        this.dispatch("passkey-registered", {
          detail: {
            nickname: nickname,
            credentialId: result.credential_id
          }
        });

        // Optionally close modal or redirect
        setTimeout(() => {
          if (window.location.pathname === "/webauthn/new") {
            window.location.href = "/profile";
          }
        }, 1500);
      } else {
        this.showError(result.error || "Failed to register passkey");
      }

    } catch (error) {
      console.error("WebAuthn registration error:", error);
      this.showError(this.getErrorMessage(error));
    } finally {
      this.setLoading(false);
    }
  }

  // Start authentication ceremony
  async authenticate(event) {
    if (event) {
      event.preventDefault();
    }

    if (!this.isWebAuthnSupported()) {
      this.showError("WebAuthn is not supported in your browser");
      return;
    }

    // One ceremony at a time. A second click would replace the first one's
    // challenge, so the passkey's answer to the first would be refused.
    if (this.authenticating) return;
    this.setAuthenticating(true);
    this.clearMessages();

    try {
      // Get authentication challenge from server. The page's own destination
      // goes with it: another tab may have opened sign-in for another app.
      const credentialRequestOptions = await this.postJSON("/sessions/webauthn/challenge", {
        email: this.getUserEmail(),
        remember_me: this.getRememberMe(),
        rd: this.getFieldValue("rd"),
        fa_state: this.getFieldValue("fa_state")
      });

      // Already signed in, in another tab
      if (credentialRequestOptions.signed_in) {
        window.location.href = credentialRequestOptions.redirect_to;
        return;
      }

      // Use modern Web Authentication API Level 3 to parse options
      // This automatically handles all base64url encoding/decoding
      const publicKeyOptions = PublicKeyCredential.parseRequestOptionsFromJSON(
        credentialRequestOptions
      );

      // Get credential via WebAuthn API
      const credential = await navigator.credentials.get({
        publicKey: publicKeyOptions
      });

      if (!credential) {
        throw new Error("Failed to get credential");
      }

      // Send assertion to server for verification
      // Use toJSON() to properly serialize the credential
      const result = await this.postJSON("/sessions/webauthn/verify", {
        credential: credential.toJSON()
      });

      // Redirect to dashboard or intended URL. The button stays off meanwhile:
      // the browser may take a while to leave, and there is nothing left to do.
      window.location.href = result.redirect_to || "/";
    } catch (error) {
      console.error("WebAuthn authentication error:", error);
      this.showError(this.getErrorMessage(error));
      this.setAuthenticating(false);
    }
  }

  // Posts to Clinch and returns its JSON answer. Throws a ServerError carrying
  // Clinch's own words when it refuses, except for an answer that names a page
  // to go to first (see sentElsewhere).
  async postJSON(url, body = {}, { retry = true } = {}) {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-CSRF-Token": this.getCSRFToken()
      },
      body: JSON.stringify(body)
    });
    const data = await response.json().catch(() => ({}));

    if (response.ok || data.reauthenticate_url || data.signin_url) return data;

    // This page's token went out of date, and here is a current one
    if (data.csrf_token && retry) {
      document.querySelector('meta[name="csrf-token"]')?.setAttribute("content", data.csrf_token);
      return this.postJSON(url, body, { retry: false });
    }

    throw new ServerError(data.error || "Clinch couldn't be reached. Please try again.");
  }

  // UI helper methods
  setLoading(isLoading) {
    if (this.hasSubmitButtonTarget) {
      this.submitButtonTarget.disabled = isLoading;
      this.submitButtonTarget.textContent = isLoading ? "Registering..." : "Register Passkey";
    }
  }

  setAuthenticating(authenticating) {
    this.authenticating = authenticating;
    if (this.hasAuthenticateButtonTarget) {
      this.authenticateButtonTarget.disabled = authenticating;
      this.authenticateButtonTarget.setAttribute("aria-busy", authenticating);
    }
  }

  showSuccess(message) {
    if (this.hasStatusTarget) {
      this.statusTarget.textContent = message;
      this.statusTarget.className = "mt-2 text-sm text-green-600";
      this.statusTarget.style.display = "block";
    }
  }

  showError(message) {
    if (this.hasErrorTarget) {
      this.errorTarget.textContent = message;
      this.errorTarget.className = "mt-2 text-sm text-red-600";
      this.errorTarget.style.display = "block";
    }
  }

  clearMessages() {
    if (this.hasStatusTarget) {
      this.statusTarget.style.display = "none";
      this.statusTarget.textContent = "";
    }
    if (this.hasErrorTarget) {
      this.errorTarget.style.display = "none";
      this.errorTarget.textContent = "";
    }
  }

  // Adding a passkey needs a session, and a recently confirmed password. The
  // server answers with where to go for whichever is missing, and sends the
  // user back here afterwards.
  sentElsewhere(answer) {
    const url = answer.reauthenticate_url || answer.signin_url;
    if (url) window.location.href = url;
    return Boolean(url);
  }

  getCSRFToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  getUserEmail() {
    // Try multiple ways to get the user email from login form
    let emailInput = document.querySelector('input[type="email"]');
    if (!emailInput) {
      emailInput = document.querySelector('input[name="email"]');
    }
    if (!emailInput) {
      emailInput = document.querySelector('input[name="session[email_address]"]');
    }
    if (!emailInput) {
      emailInput = document.querySelector('input[name="user[email_address]"]');
    }
    // Fallback to hidden webauthn_email field (e.g., on TOTP verification page)
    if (!emailInput) {
      emailInput = document.querySelector('input[name="webauthn_email"]');
    }
    return emailInput ? emailInput.value.trim() : "";
  }

  // Undefined, and so not sent, where there is no box to tick
  getRememberMe() {
    return document.querySelector('input[name="remember_me"][type="checkbox"]')?.checked;
  }

  getFieldValue(name) {
    return document.querySelector(`input[name="${name}"]`)?.value;
  }

  isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  }

  getErrorMessage(error) {
    if (error instanceof ServerError) {
      return error.message;
    }

    // Common WebAuthn errors
    if (error.name === "NotAllowedError") {
      return "Authentication was cancelled or timed out. Please try again.";
    }
    if (error.name === "SecurityError") {
      return "Security requirements not met. Make sure you're using HTTPS.";
    }
    if (error.name === "NotSupportedError") {
      return "This device doesn't support the requested authentication method.";
    }
    if (error.name === "InvalidStateError") {
      return "This authenticator has already been registered.";
    }

    // Fallback to a user-friendly message
    return "Passkey authentication failed. A browser extension may be interfering — try using your password instead.";
  }
}
