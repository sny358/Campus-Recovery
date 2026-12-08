document.addEventListener("DOMContentLoaded", () => {
  const imageInput = document.getElementById("image-input");
  const preview = document.getElementById("image-preview");

  if (imageInput && preview) {
    imageInput.addEventListener("change", () => {
      const file = imageInput.files[0];

      if (!file) {
        preview.classList.add("hidden");
        preview.src = "";
        return;
      }

      if (!file.type.startsWith("image/")) {
        alert("Please select a valid image file.");
        imageInput.value = "";
        preview.classList.add("hidden");
        return;
      }

      preview.src = URL.createObjectURL(file);
      preview.classList.remove("hidden");
    });
  }
});