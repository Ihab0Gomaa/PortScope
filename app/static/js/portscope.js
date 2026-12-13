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

        const tagSearch = document.getElementById("tag-search");
        const tagTable = document.getElementById("tag-table-body");
        const tagEmpty = document.getElementById("tag-search-empty");
        if (tagSearch && tagTable && tagEmpty) {
            tagSearch.addEventListener("input", () => {
                const query = tagSearch.value.trim().toLowerCase();
                let visibleRows = 0;

                tagTable.querySelectorAll("tr[data-tag-search]").forEach((row) => {
                    const currentValues = Array.from(
                        row.querySelectorAll("input:not([type='hidden'])"),
                        (input) => input.value
                    ).join(" ");
                    const searchable = (row.dataset.tagSearch + " " + currentValues).toLowerCase();
                    const visible = searchable.includes(query);
                    row.hidden = !visible;
                    if (visible) visibleRows += 1;
                });

                tagEmpty.hidden = visibleRows !== 0;
            });
        }
    });
})();
