import { Controller } from "@hotwired/stimulus"

/**
 * Asks for the password over the page when the server won't take a form without
 * it (see RecentAuthentication), then sends that form again. The form never
 * leaves the page, so nothing in it is lost, chosen files included.
 */
export default class extends Controller {
  static targets = ["dialog", "password"]

  dialogTargetConnected(dialog) {
    dialog.showModal()
  }

  /**
   * Hears about every form Turbo sends: the one that gets refused, and then the
   * dialog's own.
   */
  submitted({ detail: { formSubmission, fetchResponse } }) {
    const { formElement: form, submitter } = formSubmission
    const status = fetchResponse?.statusCode

    if (!this.element.contains(form)) {
      if (status === 403) this.refused = { form, submitter }
    } else if (status === 204) {
      this.sendAgain()
    } else if (status === 422) {
      this.passwordTarget.value = ""
      this.passwordTarget.focus()
    }
  }

  cancel() {
    this.dialogTarget.close()
  }

  // However it was closed: Continue, Cancel or the Escape key.
  closed() {
    this.element.replaceChildren()
  }

  sendAgain() {
    const { form, submitter } = this.refused
    this.dialogTarget.close()

    // Turbo makes a form for a link that isn't a GET, and has removed it by now.
    if (!form.isConnected) document.body.append(form)

    // "Are you sure?" was answered the first time.
    const questions = [form, submitter]
      .filter((element) => element?.hasAttribute("data-turbo-confirm"))
      .map((element) => [element, element.getAttribute("data-turbo-confirm")])

    questions.forEach(([element]) => element.removeAttribute("data-turbo-confirm"))
    form.requestSubmit(submitter)
    questions.forEach(([element, question]) => element.setAttribute("data-turbo-confirm", question))
  }
}
