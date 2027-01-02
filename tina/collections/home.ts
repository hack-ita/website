import { Collection } from "tinacms";

const Home: Collection = {
  name: "home",
  label: "Home Page",

  // MUST be a directory
  path: "content",
  format: "md",

  // Restrict this collection to ONLY _index.md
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
      type: "string",
      name: "intro",
      label: "Text under the title",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "object",
      name: "percorsi",
      label: "Where to begin",
      fields: [
        {
          type: "string",
          name: "title",
          label: "Title",
        },
        {
          type: "object",
          name: "voci",
          label: "Card",
          list: true,
          fields: [
            {
              type: "string",
              name: "title",
              label: "Title",
            },
            {
              type: "string",
              name: "content",
              label: "Text",
              ui: {
                component: "textarea",
              },
            },
          ],
        },
      ],
    },

    /* =====================
     * About Section
     * ===================== */

    {
      type: "object",
      name: "about",
      label: "About Section",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable About Section",
        },
        {
          type: "image",
          name: "image",
          label: "About Image",
        },
        {
          type: "string",
          name: "title",
          label: "About Title",
        },
        {
          type: "string",
          name: "content",
          label: "About Content",
          ui: {
            component: "textarea",
          },
        },
      ],
    },
    {
      type: "object",
      name: "faqs",
      label: "Questions",
      fields: [
        {
          type: "boolean",
          name: "enable",
          label: "Enable",
        },
        {
          type: "string",
          name: "title",
          label: "Title",
        },
        {
          type: "object",
          name: "faq",
          label: "Question",
          list: true,
          fields: [
            {
              type: "string",
              name: "title",
              label: "Title",
            },
            {
              type: "string",
              name: "content",
              label: "Text",
              ui: {
                component: "textarea",
              },
            },
          ],
        },
      ],
    },
  ],
};

export default Home;