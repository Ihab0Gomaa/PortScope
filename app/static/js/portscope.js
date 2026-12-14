(() => {
    "use strict";

    document.addEventListener("click", (event) => {
        const dismissButton = event.target.closest("[data-dismiss-flash]");
        if (dismissButton) {
            const message = dismissButton.closest(".flash-message");
            if (message) message.remove();
        }
    });

    document.addEventListener("DOMContentLoaded", () => {
        const oldSelect = document.getElementById("old_id");
        const newSelect = document.getElementById("new_id");

        if (oldSelect && newSelect) {
            const updateComparisonOptions = () => {
                Array.from(oldSelect.options).forEach((option) => {
                    option.disabled = option.value === newSelect.value && option.value !== "";
                });
                Array.from(newSelect.options).forEach((option) => {
                    option.disabled = option.value === oldSelect.value && option.value !== "";
                });
            };

            oldSelect.addEventListener("change", updateComparisonOptions);
            newSelect.addEventListener("change", updateComparisonOptions);
            updateComparisonOptions();

            const compareForm = oldSelect.closest("form");
            if (compareForm) {
                compareForm.addEventListener("submit", (event) => {
                    if (oldSelect.value && oldSelect.value === newSelect.value) {
                        event.preventDefault();
                        window.alert("Please select two different scans to compare.");
                    }
                });
            }
        }

        const fileInput = document.getElementById("xmlfile");
        const selectedFile = document.getElementById("selected-file-name");
        if (fileInput && selectedFile) {
            fileInput.addEventListener("change", () => {
                const file = fileInput.files && fileInput.files[0];
                selectedFile.textContent = file ? file.name : "No file selected";
            });
        }

        const savedTagsForm = document.getElementById("saved-tags-form");
        if (savedTagsForm) {
            const editableInputs = Array.from(
                savedTagsForm.querySelectorAll("input:not([type='hidden'])")
            );
            const saveButton = document.getElementById("save-tags-button");
            const changeStatus = document.getElementById("tag-change-status");
            const originalValues = new Map(
                editableInputs.map((input) => [input, input.value])
            );

            const hasUnsavedChanges = () => editableInputs.some(
                (input) => input.value !== originalValues.get(input)
            );

            const updateSaveState = () => {
                const dirty = hasUnsavedChanges();
                savedTagsForm.dataset.dirty = dirty ? "true" : "false";
                if (saveButton) saveButton.disabled = !dirty;
                if (changeStatus) {
                    changeStatus.textContent = dirty
                        ? "Unsaved changes"
                        : "No unsaved changes";
                    changeStatus.classList.toggle("is-dirty", dirty);
                }
            };

            editableInputs.forEach((input) => {
                input.addEventListener("input", updateSaveState);
                input.addEventListener("change", updateSaveState);
            });

            savedTagsForm.addEventListener("submit", (event) => {
                if (!hasUnsavedChanges()) {
                    event.preventDefault();
                    return;
                }

                const rowsBeingRemoved = Array.from(
                    savedTagsForm.querySelectorAll("tbody tr")
                ).filter((row) => {
                    const originalDevice = row.querySelector(
                        'input[name^="original_device_tag_"]'
                    )?.value.trim();
                    const originalService = row.querySelector(
                        'input[name^="original_service_tag_"]'
                    )?.value.trim();
                    const device = row.querySelector(
                        'input[name^="device_tag_"]:not([type="hidden"])'
                    )?.value.trim();
                    const service = row.querySelector(
                        'input[name^="service_tag_"]:not([type="hidden"])'
                    )?.value.trim();

                    return (originalDevice || originalService) && !device && !service;
                });

                if (rowsBeingRemoved.length > 0 && !window.confirm(
                    "This will remove " + rowsBeingRemoved.length
                    + " saved tag " + (rowsBeingRemoved.length === 1 ? "entry" : "entries")
                    + ". Continue?"
                )) {
                    event.preventDefault();
                    return;
                }

                savedTagsForm.dataset.submitting = "true";
            });

            window.addEventListener("beforeunload", (event) => {
                if (hasUnsavedChanges() && savedTagsForm.dataset.submitting !== "true") {
                    event.preventDefault();
                    event.returnValue = "";
                }
            });

            updateSaveState();
        }
    });
})();
