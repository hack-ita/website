import { Collection } from "tinacms";

const Services: Collection = {
  name: "services",
  label: "Service Pages",

  path: "content/servizi",
  format: "md",

  match: {
    exclude: "_index",
  },

  fields: [
    {
      type: "string",
      name: "title",
      label: "Service Title",
      isTitle: true,
      required: true,
    },
    {
      type: "string",
      name: "seo_title",
      label: "Title for Google (50-60 characters, with | HackITA)",
    },
    {
      type: "string",
      name: "hero_title",
      label: "Visible title (H1)",
    },
    {
      type: "string",
      name: "image_alt",
      label: "Image description",
    },
    {
      type: "string",
      name: "scheda",
      label: "Short text for the card",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "string",
      name: "scheda_pulsante",
      label: "Button of the card",
    },
    {
      type: "string",
      name: "description",
      label: "Description",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "image",
      name: "image",
      label: "Featured Image",
    },

    /* =====================
     * Page Body
     * ===================== */

    {
      label: "Content",
      name: "body",
      isBody: true,
      type: "rich-text",
    },
  ],
};

export default Services;
