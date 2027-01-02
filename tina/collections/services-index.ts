import { Collection } from "tinacms";

const ServicesIndex: Collection = {
  name: "servicesIndex",
  label: "Services Page",

  path: "content/servizi",
  format: "md",

  match: {
    include: "_index",
  },

  ui: {
    allowedActions: {
      create: false,
      delete: false,
    },
  },

  fields: [
    {
      type: "string",
      name: "title",
      label: "Page Title",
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
      name: "description",
      label: "Description for Google (150-160 characters)",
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
     * Content Section
     * ===================== */

    {
      type: "object",
      name: "content",
      label: "Main Content",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable Section",
        },
        {
          type: "string",
          name: "title",
          label: "Section Title",
        },
        {
          type: "string",
          name: "content",
          label: "Section Content",
          ui: {
            component: "textarea",
          },
        },
      ],
    },

    /* =====================
     * Stats Section
     * ===================== */

    {
      type: "object",
      name: "stats",
      label: "Stats Section",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable Section",
        },
        {
          type: "string",
          name: "title",
          label: "Stats Title",
        },
      ],
    },
  ],
};

export default ServicesIndex;
